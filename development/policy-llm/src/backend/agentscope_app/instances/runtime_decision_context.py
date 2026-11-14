"""Bounded, provenance-preserving context for runtime semantic decisions.

The intent updater sees only the prior typed state and one new trusted user
message.  The decision model sees the resulting state, the current hook, a
small policy summary, and cited/recent user text.  Tool output is never copied
into the instruction-bearing context; only its identity and digest remain.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re


class RuntimeDecisionContextError(ValueError):
    pass


TRUSTED_USER_CHANNELS = {'user_message_accepted', 'user_question_answered'}
FACT_KEY = re.compile(r'^[a-z][a-z0-9_.:-]{2,79}$')
MAX_FACTS = 32
MAX_FACTS_PER_DELTA = 8
MAX_QUOTE_CHARS = 240
MAX_VALUE_CHARS = 500
MAX_RECENT_USER_MESSAGES = 2
MAX_RECENT_UNTRUSTED_OBSERVATIONS = 8
DEFAULT_CONTEXT_BYTES = 12_000


def _encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def _digest(value):
    return hashlib.sha256(_encoded(value)).hexdigest()


def _message_map(messages):
    if not isinstance(messages, list) or len(messages) > 500:
        raise RuntimeDecisionContextError('运行时对话记录数量不合法')
    indexed = {}
    for message in messages:
        if (not isinstance(message, dict) or set(message) != {'id', 'role', 'channel', 'trusted', 'text'}
                or not isinstance(message['id'], str) or not message['id'] or message['id'] in indexed
                or message['role'] not in ('user', 'assistant', 'tool', 'system')
                or not isinstance(message['trusted'], bool) or not isinstance(message['text'], str)):
            raise RuntimeDecisionContextError('运行时对话记录格式不合法')
        indexed[message['id']] = message
    return indexed


def new_intent_state():
    return {'schema': 'RuntimeIntentState/1', 'revision': 0, 'facts': [],
            'update_hash': _digest({'schema': 'RuntimeIntentState/1', 'revision': 0})}


def _validate_state(state):
    if (not isinstance(state, dict) or set(state) != {'schema', 'revision', 'facts', 'update_hash'}
            or state.get('schema') != 'RuntimeIntentState/1'
            or type(state.get('revision')) is not int or state['revision'] < 0
            or not isinstance(state.get('facts'), list) or len(state['facts']) > MAX_FACTS
            or not re.fullmatch(r'[0-9a-f]{64}', str(state.get('update_hash', '')))):
        raise RuntimeDecisionContextError('意图状态版本不合法')
    for fact in state['facts']:
        if (not isinstance(fact, dict)
                or set(fact) != {'key', 'kind', 'value', 'quote', 'source_message_id'}
                or not FACT_KEY.fullmatch(str(fact.get('key', '')))
                or fact.get('kind') not in ('goal', 'constraint', 'preference', 'resource_need')
                or not isinstance(fact.get('value'), str) or not 1 <= len(fact['value']) <= MAX_VALUE_CHARS
                or not isinstance(fact.get('quote'), str) or not 1 <= len(fact['quote']) <= MAX_QUOTE_CHARS
                or not isinstance(fact.get('source_message_id'), str) or not fact['source_message_id']):
            raise RuntimeDecisionContextError('意图状态事实格式不合法')


def intent_update_input(state, message):
    """Return the complete input for one incremental intent-model call."""
    _message_map([message])
    _validate_state(state)
    if (message['role'] != 'user' or not message['trusted']
            or message['channel'] not in TRUSTED_USER_CHANNELS):
        raise RuntimeDecisionContextError('只有可信原生用户消息可以更新意图状态')
    return {'schema': 'RuntimeIntentUpdateInput/1', 'previous_state': copy.deepcopy(state),
            'new_user_message': copy.deepcopy(message),
            'allowed_fact_kinds': ['goal', 'constraint', 'preference', 'resource_need'],
            'authority': 'intent_only_not_permission'}


def apply_intent_delta(state, message, delta):
    """Validate one model-produced delta against its exact user message."""
    intent_update_input(state, message)
    if (not isinstance(delta, dict) or set(delta) != {'source_message_id', 'facts'}
            or delta['source_message_id'] != message['id'] or not isinstance(delta['facts'], list)
            or len(delta['facts']) > MAX_FACTS_PER_DELTA):
        raise RuntimeDecisionContextError('意图增量没有绑定当前用户消息')
    active = {fact['key']: copy.deepcopy(fact) for fact in state.get('facts', [])}
    for fact in delta['facts']:
        if (not isinstance(fact, dict) or set(fact) != {'key', 'kind', 'value', 'quote'}
                or not isinstance(fact['key'], str) or not FACT_KEY.fullmatch(fact['key'])
                or fact['kind'] not in ('goal', 'constraint', 'preference', 'resource_need')
                or not isinstance(fact['value'], str) or not 1 <= len(fact['value']) <= MAX_VALUE_CHARS
                or not isinstance(fact['quote'], str) or not 1 <= len(fact['quote']) <= MAX_QUOTE_CHARS
                or fact['quote'] not in message['text']):
            raise RuntimeDecisionContextError('意图事实缺少可核对的用户原句')
        active[fact['key']] = {**copy.deepcopy(fact), 'source_message_id': message['id']}
    facts = list(active.values())
    if len(facts) > MAX_FACTS:
        raise RuntimeDecisionContextError('活动意图事实超过上限')
    revision = state['revision'] + 1
    value = {'schema': 'RuntimeIntentState/1', 'revision': revision, 'facts': facts}
    value['update_hash'] = _digest({'previous': state['update_hash'], 'revision': revision,
                                    'source_message_id': message['id'], 'facts': facts})
    return value


def _authorization(messages_by_id, authorization, hook):
    if authorization is None:
        return None
    required = {'source_message_id', 'question_id', 'decision', 'grant_scope', 'operation', 'target'}
    if not isinstance(authorization, dict) or set(authorization) != required:
        raise RuntimeDecisionContextError('授权证据格式不合法')
    source = messages_by_id.get(authorization['source_message_id'])
    expected = 'agentscope_expand_' + hook['id'] + '_' + authorization['grant_scope']
    if (not source or source['role'] != 'user' or not source['trusted']
            or source['channel'] != 'user_question_answered'
            or authorization['question_id'] != expected
            or authorization['decision'] != 'allow'
            or authorization['grant_scope'] not in ('target', 'rule')
            or authorization['operation'] != hook['operation']
            or authorization['target'] != hook['target']):
        raise RuntimeDecisionContextError('授权证据没有绑定当前原生问题和 Hook')
    return copy.deepcopy(authorization)


def project_runtime_decision_context(messages, state, hook, policy_summary, authorization=None,
                                     max_context_bytes=DEFAULT_CONTEXT_BYTES):
    """Project a long transcript into a bounded decision-model input."""
    indexed = _message_map(messages)
    _validate_state(state)
    evidence = []
    for fact in state.get('facts', []):
        source = indexed.get(fact.get('source_message_id'))
        if (not source or source['role'] != 'user' or not source['trusted']
                or source['channel'] not in TRUSTED_USER_CHANNELS or fact.get('quote') not in source['text']):
            raise RuntimeDecisionContextError('意图状态引用了不可核对的消息')
        evidence.append({'fact_key': fact['key'], 'kind': fact['kind'], 'value': fact['value'],
                         'quote': fact['quote'], 'source_message_id': source['id']})
    recent = [{'id': item['id'], 'channel': item['channel'], 'text': item['text'][:1000]}
              for item in messages if item['role'] == 'user' and item['trusted']
              and item['channel'] in TRUSTED_USER_CHANNELS][-MAX_RECENT_USER_MESSAGES:]
    untrusted_items = [{'id': item['id'], 'channel': item['channel'],
                        'sha256': hashlib.sha256(item['text'].encode()).hexdigest(),
                        'byte_count': len(item['text'].encode()), 'content_included': False}
                       for item in messages if not item['trusted'] or item['role'] == 'tool']
    untrusted = {'count': len(untrusted_items), 'aggregate_hash': _digest(untrusted_items),
                 'recent': untrusted_items[-MAX_RECENT_UNTRUSTED_OBSERVATIONS:],
                 'omitted_count': max(0, len(untrusted_items) - MAX_RECENT_UNTRUSTED_OBSERVATIONS)}
    raw_bytes = sum(len(item['text'].encode()) for item in messages)
    context = {
        'schema': 'RuntimeDecisionContext/1',
        'authority': 'semantic_decision_only_no_dsl_write_or_apply',
        'intent_state': {'revision': state['revision'], 'update_hash': state['update_hash'],
                         'evidence': evidence},
        'current_hook': copy.deepcopy(hook),
        'policy_summary': copy.deepcopy(policy_summary),
        'authorization_evidence': _authorization(indexed, authorization, hook),
        'recent_user_messages': recent,
        'untrusted_observations': untrusted,
        'dialogue_projection': {'message_count': len(messages), 'raw_text_bytes': raw_bytes,
                                'omitted_message_count': len(messages) - len(recent),
                                'transcript_hash': _digest(messages)},
        'output_contract': {
            'decision': ['KEEP', 'ASK_USER', 'PROPOSE_EXPAND', 'PROPOSE_TIGHTEN', 'BLOCK'],
            'execution_action': ['CONTINUE', 'REPLAN', 'PAUSE', 'BLOCK'],
            'dsl_allowed': False,
            'evidence_refs_required': True,
        },
    }
    size = len(_encoded(context))
    context['dialogue_projection']['projected_json_bytes'] = size
    size = len(_encoded(context))
    context['dialogue_projection']['projected_json_bytes'] = size
    if size > max_context_bytes:
        raise RuntimeDecisionContextError('运行时决策上下文超过上限')
    return context
