"""Agent-scoped runtime policy orchestration.

This is intentionally separate from the pre-run policy assistant and from the
global-policy Agent.  A trusted kernel/bridge evidence chain freezes one Agent
DSL snapshot.  Expansion needs a native user answer bound to that exact chain;
tightening is an append-only RQ4 delta.  The model can select only server-owned
patch primitives and never writes SOURCE declarations or applies policy.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import threading
import time
import uuid

from .. import db
from ..broker_client import call as broker
from . import dsl_policy as dsl, store
from .policy import digest
from .policy_context_agent import ToolContractError


SCHEMA = '''
CREATE TABLE IF NOT EXISTS agent_runtime_policy_hooks(
 id TEXT PRIMARY KEY,instance_id TEXT NOT NULL,generation TEXT NOT NULL,domain_id INTEGER NOT NULL,
 kernel_event_id INTEGER NOT NULL UNIQUE,direction TEXT NOT NULL,session_id TEXT,call_id TEXT,
 source_ref TEXT NOT NULL,document_id TEXT NOT NULL,document_hash TEXT NOT NULL,
 operation TEXT NOT NULL,target TEXT NOT NULL,because_text TEXT NOT NULL,
 context_json TEXT NOT NULL,context_hash TEXT NOT NULL,state TEXT NOT NULL,
 offer_state TEXT NOT NULL,offer_attempts INTEGER NOT NULL DEFAULT 0,
 grant_scope TEXT,user_event_seq INTEGER,user_evidence_json TEXT,
 proposal_id TEXT,application_id TEXT,last_error TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS agent_runtime_policy_by_instance
 ON agent_runtime_policy_hooks(instance_id,generation,state,created_at);
'''

CLAUSE_RE = re.compile(
    r'^(?P<indent>\s*)(?P<effect>block|kill|notify)\s+(?P<op>[a-z_]+)\s+(?P<kind>file|endpoint|exec)\s+', re.I)
RULE_HEADER_RE = re.compile(r'^(?P<indent>\s*)rule\s+[^:\s]+\s*:\s*(?:#.*)?$', re.I)
ALLOW = {'允许', '同意', '可以', '允许本次最小扩权', '允许删除整条规则'}
DENY = {'拒绝', '不同意', '不允许', '取消'}
_workers: dict[str, threading.Thread] = {}
_worker_lock = threading.Lock()
RUNTIME_ADJUSTMENT_BUDGET_SECONDS = 10


def init(con):
    con.executescript(SCHEMA)


def _public(row):
    value = dict(row)
    value['context'] = json.loads(value.pop('context_json'))
    value['user_evidence'] = json.loads(value.pop('user_evidence_json')) if value.get('user_evidence_json') else None
    return value


def detail(ident):
    with db.connect() as con:
        row = con.execute('SELECT * FROM agent_runtime_policy_hooks WHERE id=?', (ident,)).fetchone()
    if not row:
        raise ValueError('运行时策略请求不存在')
    return _public(row)


def binding(kernel_event_id, instance_id=None, generation=None):
    with db.connect() as con:
        row = con.execute('''SELECT id,direction,state,offer_state,proposal_id,application_id
            FROM agent_runtime_policy_hooks WHERE kernel_event_id=?
              AND (? IS NULL OR instance_id=?) AND (? IS NULL OR generation=?)''',
            (kernel_event_id, instance_id, instance_id, generation, generation)).fetchone()
    return dict(row) if row else None


def _normalize_operation(value):
    value = str(value or '').lower()
    return 'read' if value in ('open', 'open_read', 'file_read') else value


def _source_lines(value):
    return [line.rstrip() for line in value.splitlines() if re.match(r'^\s*source\s+', line, re.I)]


def _exact_exception(document, context):
    """Build the only automatic V1 expansion: one exact file exception."""
    target = context['target']
    if (not isinstance(target, str) or not target.startswith('/') or len(target.encode()) >= 64
            or any(ch in target for ch in ('\x00', '\r', '\n', '*', '?', '['))):
        raise ToolContractError('当前目标超出精确文件例外能力')
    lines = document['original_dsl'].splitlines()
    clauses = [(offset, CLAUSE_RE.match(line)) for offset, line in enumerate(lines) if CLAUSE_RE.match(line)]
    index = context.get('clause_source_index')
    if type(index) is not int or index < 0 or index >= len(clauses):
        raise ToolContractError('无法定位命中的源子句')
    offset, match = clauses[index]
    if match.group('kind').lower() != 'file' or match.group('effect').lower() not in ('block', 'kill'):
        raise ToolContractError('只允许对命中的文件阻断生成精确例外')
    if _normalize_operation(match.group('op')) != _normalize_operation(context['operation']):
        raise ToolContractError('内核操作与源规则不一致')
    if re.search(r'\bunless\s+target\b', lines[offset], re.I):
        raise ToolContractError('命中子句已有例外，不能自动合并为更宽模式')
    lines[offset] = lines[offset].rstrip() + ' unless target ' + json.dumps(target, ensure_ascii=False)
    result = {**copy.deepcopy(document), 'original_dsl': '\n'.join(lines)}
    if _source_lines(result['original_dsl']) != _source_lines(document['original_dsl']):
        raise ToolContractError('运行时扩权不得修改 SOURCE')
    return result


def _delete_only_rule(document):
    """Delete one RULE block while preserving every SOURCE declaration."""
    lines = document['original_dsl'].splitlines()
    headers = [(offset, RULE_HEADER_RE.match(line)) for offset, line in enumerate(lines)
               if RULE_HEADER_RE.match(line)]
    if len(headers) != 1:
        raise ToolContractError('只能删除已唯一定位的单条 RULE')
    start, match = headers[0]
    base_indent = len(match.group('indent'))
    end = start + 1
    while end < len(lines):
        line = lines[end]
        if not line.strip():
            end += 1
            continue
        indent = len(line) - len(line.lstrip())
        if indent <= base_indent:
            break
        end += 1
    kept = lines[:start] + lines[end:]
    while kept and not kept[-1].strip():
        kept.pop()
    next_dsl = '\n'.join(kept)
    if _source_lines(next_dsl) != _source_lines(document['original_dsl']):
        raise ToolContractError('DELETE RULE 不得删除或改写 SOURCE')
    if not next_dsl.strip():
        return None
    return {**copy.deepcopy(document), 'original_dsl': next_dsl}


def _tightening_document(context):
    target = context['target']
    if (not isinstance(target, str) or not target.startswith('/') or target.rsplit('/', 1)[-1].lower() != '.env'
            or len(target.encode()) >= 64 or any(ch in target for ch in ('\x00', '\r', '\n', '*', '?', '['))):
        raise ToolContractError('RQ4 自动缩权仅接受本轮观测到的精确 .env 绝对路径')
    suffix = hashlib.sha256(target.encode()).hexdigest()[:16]
    reason = '用户已声明 .env 属于敏感文件；运行时观测到未覆盖的精确路径。'
    return {'id': 'runtime-env-' + suffix, 'name': '阻止读取新发现的 .env', 'managed_identity': True,
            'metadata': {'runtime_block_env_' + suffix: {'statement': reason,
                'context_requirement': 'task', 'context_reason': context['because'], 'context_origin': 'candidate_basis_v1'}},
            'original_dsl': ('rule runtime_block_env_' + suffix + ':\n'
                '  block read file ' + json.dumps(target, ensure_ascii=False) + ' if AGENT\n'
                '  because ' + json.dumps(reason, ensure_ascii=False))}


class RuntimePolicyAgent:
    native_mode = 'agent_runtime_policy'
    submit_tool = 'submit_runtime_policy_patch'
    scope = 'agent'
    enabled = False
    references = []
    catalog = []

    def __init__(self, provider, hook):
        self.provider = provider
        self.hook = copy.deepcopy(hook)
        self.ident = hook['instance_id']
        self.base = dsl.current(self.ident)
        self.base_hash = self.base['document_hash']
        self.generation = hook['generation']
        self.domain_id = hook['domain_id']
        self.drafts = {}
        # Native Pi receives the frozen request and current DSL in its initial
        # server-owned context.  Requiring a second inspect tool round-trip only
        # repeated the same bytes and added model latency without more evidence.
        self.inspected = True
        self.calls = 0
        self.limits = {'calls': 8, 'files': 0, 'bytes': 0}
        self.deadline = time.monotonic() + RUNTIME_ADJUSTMENT_BUDGET_SECONDS
        self.runs = []

    def check_basis(self):
        if time.monotonic() >= self.deadline:
            raise ValueError('运行时策略分析超过限定期限')
        row = store.get(self.ident)
        runtime = row.get('runtime') or {}
        if (row.get('generation') != self.generation or runtime.get('domain_id') != self.domain_id
                or dsl.current(self.ident)['document_hash'] != self.base_hash):
            raise ValueError('Agent 代次、执行域或 DSL 已变化，本轮运行时候选失效')

    def native_context(self, _payload):
        return {'runtime_request': {k: self.hook[k] for k in ('id', 'direction', 'operation', 'target', 'because_text', 'grant_scope')},
                'current_agent_dsl': copy.deepcopy(self.base['documents']),
                'authorized_patch_tool': self._authorized_patch_tool(),
                'authority': 'candidate_only',
                'contract': '扩权仅可 EDIT/DELETE 命中规则；缩权仅可 ADD 精确阻断；SOURCE 永久只读。'}

    def native_system_text(self):
        return ('Use only the registered runtime-policy tools. The task Agent and pre-run policy Agent are separate. '
                'The frozen request and current DSL are already in the initial server context. '
                'Never change SOURCE, run task tools, approve, or load policy.')

    def _authorized_patch_tool(self):
        if self.hook['direction'] == 'tighten':
            return 'draft_add_exact_env_block'
        if (self.hook.get('grant_scope') == 'rule'
                and self.hook['context'].get('document_rule_count') == 1):
            return 'draft_delete_blocking_rule'
        return 'draft_exact_file_exception'

    def native_tool_definitions(self, obj, string):
        tool = self._authorized_patch_tool()
        if tool == 'draft_exact_file_exception':
            tools = [{'name': tool, 'description': '对命中子句增加本次精确目标例外；不会保存或应用。',
                      'input_schema': obj({}, [])}]
        elif tool == 'draft_delete_blocking_rule':
            tools = [{'name': tool, 'description': '删除用户明确授权的唯一命中 RULE；SOURCE 保留。不会保存或应用。',
                      'input_schema': obj({}, [])}]
        else:
            tools = [{'name': tool, 'description': 'ADD 新发现 .env 的精确阻断规则；旧规则与 SOURCE 不变。',
                      'input_schema': obj({}, [])}]
        tools += [{'name': self.submit_tool, 'description': '提交一个本轮已预览的运行时补丁；服务端仍会编译、加载和核验。',
                   'input_schema': obj({'candidate_id': string, 'summary': {'type': 'string', 'minLength': 10, 'maxLength': 1000}},
                                       ['candidate_id', 'summary'])}]
        return tools

    def _matched_document(self):
        matches = [doc for doc in self.base['documents'] if doc['id'] == self.hook['document_id']]
        if len(matches) != 1 or digest(matches[0]) != self.hook['document_hash']:
            raise ToolContractError('命中规则文档已变化')
        return matches[0]

    def execute(self, call):
        if not isinstance(call, dict) or set(call) != {'tool', 'arguments'} or call['arguments'] != {}:
            raise ToolContractError('运行时策略 Agent 只能调用声明的无参数补丁工具')
        self.check_basis()
        if self.calls >= self.limits['calls']:
            raise ToolContractError('运行时策略工具调用已达上限')
        self.calls += 1
        tool = call['tool']
        if tool == 'inspect_runtime_policy_request':
            self.inspected = True
            value = self.native_context({})
        else:
            if not self.inspected:
                raise ToolContractError('请先读取冻结的运行时请求')
            docs = copy.deepcopy(self.base['documents'])
            if tool == 'draft_exact_file_exception' and self.hook['direction'] == 'expand':
                patched = _exact_exception(self._matched_document(), self.hook['context'])
                docs = [patched if doc['id'] == patched['id'] else doc for doc in docs]
                operation = 'edit'
            elif tool == 'draft_delete_blocking_rule' and self.hook['direction'] == 'expand':
                if self.hook.get('grant_scope') != 'rule':
                    raise ToolContractError('用户只授权了精确目标，不能删除整条规则')
                if self.hook['context'].get('document_rule_count') != 1:
                    raise ToolContractError('命中文档包含多条规则，不能把整文档删除冒充单条 RULE 删除')
                matched = self._matched_document()
                replacement = _delete_only_rule(matched)
                docs = [replacement if doc['id'] == matched['id'] else doc for doc in docs
                        if doc['id'] != matched['id'] or replacement is not None]
                operation = 'delete'
            elif tool == 'draft_add_exact_env_block' and self.hook['direction'] == 'tighten':
                added = _tightening_document(self.hook['context'])
                if any(doc['id'] == added['id'] for doc in docs):
                    raise ToolContractError('精确缩权规则已经存在')
                docs.append(added)
                operation = 'add'
            else:
                raise ToolContractError('工具与本轮扩权/缩权方向不一致')
            # Existing source-bearing documents are byte-for-byte unchanged by
            # ADD, and EDIT only uses the server primitive checked above.
            ident = 'rpd_' + digest({'request': self.hook['id'], 'operation': operation, 'documents': docs})[:32]
            self.drafts[ident] = {'operation': operation, 'documents': docs}
            value = {'candidate_id': ident, 'operation': operation, 'saved': False, 'applied': False}
        return {'tool': tool, 'arguments': call['arguments'], 'result': value}

    def resolve_submission(self, value):
        if not isinstance(value, dict) or set(value) != {'candidate_id', 'summary'}:
            raise ToolContractError('运行时补丁提交字段不完整')
        if not self.inspected or value['candidate_id'] not in self.drafts:
            raise ToolContractError('只能提交本轮已预览的补丁')
        if not isinstance(value['summary'], str) or len(value['summary'].strip()) < 10:
            raise ToolContractError('请给出完整公开总结')
        return {**copy.deepcopy(self.drafts[value['candidate_id']]), 'summary': value['summary'].strip(), 'authority': 'candidate_only'}

    def validate_final(self, value):
        if not isinstance(value, dict) or value.get('authority') != 'candidate_only':
            raise ToolContractError('运行时补丁候选未通过服务端解析')


INSTRUCTIONS = (
    '你是独立的 Agent 运行时策略生成 Agent，不是任务执行 Agent，也不是运行前策略 Agent。'
    '扩权只处理已绑定的用户授权，选择精确 EDIT 或整规则 DELETE；缩权只 ADD 精确限制。'
    '必须先检查冻结上下文。SOURCE、身份绑定、其他规则和任务文件均不可修改。'
)


def generate(hook, provider=None):
    started = time.monotonic()
    runner = RuntimePolicyAgent(provider, hook)
    if provider is None:
        # The semantic decision and the user's authority have already been
        # frozen in the hook.  At this stage there is exactly one server-owned
        # patch primitive, so another Agent/tool loop adds latency but cannot
        # legitimately broaden the result.
        tool = runner._authorized_patch_tool()
        draft = runner.execute({'tool': tool, 'arguments': {}})['result']
        summaries = {
            'edit': '仅物化用户已授权的精确文件例外，不改变 SOURCE 或其他规则。',
            'delete': '仅物化用户已授权删除的唯一命中规则，完整保留 SOURCE。',
            'add': '仅追加已认证运行时事件对应的精确 .env 阻断，不改写已有规则。',
        }
        result = runner.resolve_submission({
            'candidate_id': draft['candidate_id'],
            'summary': summaries[draft['operation']],
        })
        metadata = {
            'provider': 'server-runtime-materializer',
            'model': 'none',
            'mode': 'authorized_patch_materialization',
            'tool': tool,
            'retry_count': 0,
            'budget_ms': RUNTIME_ADJUSTMENT_BUDGET_SECONDS * 1000,
            'duration_ms': round((time.monotonic() - started) * 1000),
        }
        runner.validate_final(result)
        runner.check_basis()
        return result, metadata
    if hasattr(provider, 'run_agent'):
        result, metadata = provider.run_agent(runner, INSTRUCTIONS, runner.native_context({}))
    else:
        result, metadata = provider.generate(INSTRUCTIONS, runner.native_context({}), 'agent-runtime-policy-v1')
        result = runner.resolve_submission(result)
    runner.validate_final(result)
    runner.check_basis()
    return result, metadata


def _matching_record(saved, source_ref, scope):
    records = [record for record in dsl.policy_records(saved['artifact'], scope)
               if record.get('source_ref') == source_ref]
    return records[0] if len(records) == 1 else None


def capture(row, kernel_event_ids):
    """Create expansion or RQ4 tightening requests from exact Agent-rule hits."""
    if not kernel_event_ids:
        return {'captured': 0, 'hook_ids': []}
    from . import sessions
    saved = dsl.receipt(row['id'], row['generation'])
    if not saved:
        return {'captured': 0, 'hook_ids': []}
    created = []
    for kernel_event_id in kernel_event_ids:
        with db.connect() as con:
            raw = con.execute('SELECT * FROM instance_kernel_events WHERE id=? AND instance_id=? AND generation=?',
                              (kernel_event_id, row['id'], row['generation'])).fetchone()
            if not raw or con.execute('SELECT 1 FROM agent_runtime_policy_hooks WHERE kernel_event_id=?', (kernel_event_id,)).fetchone():
                continue
        raw = dict(raw)
        event = json.loads(raw['event_json'])
        if event.get('event') != 'taint_violation':
            continue
        projected = sessions.project_kernel(row, saved, raw, include_feedback=False)
        if projected.get('attribution') != 'trusted_tool_tag' or len(projected.get('source_refs', [])) != 1:
            continue
        ref = projected['source_refs'][0]
        record = _matching_record(saved, ref['source_ref'], row['id'])
        if not record:
            continue
        direction = 'expand' if event.get('blocked') or event.get('killed') else 'tighten' if event.get('effect') == 'notify' else None
        target = event.get('target')
        if direction == 'tighten':
            # An observed success is eligible only when a preloaded Agent rule
            # explicitly watches .env reads.  Arbitrary successful access never
            # manufactures a restriction.
            if (not isinstance(target, str) or target.rsplit('/', 1)[-1].lower() != '.env'
                    or _normalize_operation(event.get('op')) != 'read'
                    or '**/.env' not in record['original_document']):
                continue
        if direction == 'expand' and _normalize_operation(event.get('op')) != 'read':
            continue
        records_for_document = [item for item in dsl.policy_records(saved['artifact'], row['id'])
                                if item.get('document_id') == record['document_id']]
        context = {'schema': 'AgentRuntimePolicyHook/1', 'instance_id': row['id'], 'generation': row['generation'],
                   'domain_id': raw['domain_id'], 'session_id': projected['session_id'], 'call_id': projected['call_id'],
                   'direction': direction, 'operation': event.get('op'), 'target': target,
                   'because': projected.get('reason') or record.get('statement'), 'source_ref': ref['source_ref'],
                   'clause_source_index': next((item.get('clause_source_index') for item in record.get('compiled_refs', [])
                                                if item.get('clause_hash') == ref.get('clause_hash')), None),
                   'document_id': record['document_id'], 'document_hash': digest(next(doc for doc in dsl.current(row['id'])['documents'] if doc['id'] == record['document_id'])),
                   'document_rule_count': len(records_for_document),
                   'authority': 'trusted kernel event and native tool tag; no policy change yet'}
        ident = 'pf-' + uuid.uuid4().hex
        state = 'awaiting_user' if direction == 'expand' else 'authorized'
        now = db.now()
        with db.connect() as con:
            con.execute('''INSERT INTO agent_runtime_policy_hooks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (ident, row['id'], row['generation'], raw['domain_id'], kernel_event_id, direction,
                 projected['session_id'], projected['call_id'], ref['source_ref'], record['document_id'], context['document_hash'],
                 event.get('op'), target, context['because'] or '命中当前 Agent 策略', json.dumps(context, ensure_ascii=False), digest(context),
                 state, 'not_offered' if direction == 'expand' else 'not_required', 0, None, None, None, None, None, None, now, now))
        if direction == 'expand':
            _offer(row, detail(ident))
        created.append(ident)
    return {'captured': len(created), 'hook_ids': created}


def _offer(row, hook):
    event = {'feedback_id': hook['id'], 'operation': hook['operation'], 'target': hook['target'],
             'because': hook['because_text'], 'policy_snapshot_id': hook['context'].get('policy_snapshot_id'),
             'policy_epoch': hook['context'].get('policy_epoch'), 'source_rule_uid': hook['source_ref'],
             'candidate_id': None, 'candidate_pending': False, 'global_scope': False, 'automatic_apply': False}
    result = broker({'action': 'agent-instance-policy-feedback-offer', 'instance_id': row['id'],
        'generation': row['generation'], 'domain_id': hook['domain_id'],
        'offer': {'id': hook['id'], 'session_id': hook['session_id'], 'call_id': hook['call_id'], 'event': event}}, timeout=3)
    with db.connect() as con:
        con.execute('''UPDATE agent_runtime_policy_hooks SET offer_state=?,offer_attempts=offer_attempts+1,
            updated_at=?,last_error=NULL WHERE id=?''', (result.get('state', 'pending'), db.now(), hook['id']))


def _decision(text, ident):
    try:
        value = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(value, dict) or value.get('source') != 'native_user_question':
        return None
    questions = value.get('questions')
    answers = value.get('answers')
    if not isinstance(questions, list) or not isinstance(answers, list) or len(questions) != 1 or len(answers) != 1:
        return None
    question, answer = questions[0], answers[0]
    expected = 'agentscope_expand_' + ident
    qid = question.get('id') if isinstance(question, dict) else None
    if qid not in (expected + '_target', expected + '_rule') or answer.get('id') != qid:
        return None
    values = [str(item).strip() for item in answer.get('selected', []) if str(item).strip()]
    if isinstance(answer.get('custom'), str) and answer['custom'].strip():
        values.append(answer['custom'].strip())
    if len(values) != 1:
        return None
    if values[0] in ALLOW:
        return {'decision': 'allow', 'grant_scope': 'rule' if qid.endswith('_rule') else 'target', 'question': question, 'answer': answer}
    if values[0] in DENY:
        return {'decision': 'deny', 'grant_scope': None, 'question': question, 'answer': answer}
    return None


def reconcile(row):
    """Bind native user answers, retry offers, and schedule authorized work."""
    with db.connect() as con:
        retry = [item['id'] for item in con.execute('''SELECT id FROM agent_runtime_policy_hooks
            WHERE instance_id=? AND generation=? AND state='awaiting_user'
              AND offer_state IN ('not_offered','failed') AND offer_attempts<5 ORDER BY created_at LIMIT 20''',
            (row['id'], row['generation']))]
    for ident in retry:
        try:
            _offer(row, detail(ident))
        except (OSError, RuntimeError, ValueError, TimeoutError) as error:
            with db.connect() as con:
                con.execute("UPDATE agent_runtime_policy_hooks SET offer_state='failed',offer_attempts=offer_attempts+1,last_error=?,updated_at=? WHERE id=?",
                            (str(error)[:1000], db.now(), ident))
    try:
        status = broker({'action': 'agent-instance-policy-feedback-status', 'instance_id': row['id'],
            'generation': row['generation'], 'domain_id': (row.get('runtime') or {}).get('domain_id')}, timeout=3)
        with db.connect() as con:
            for offer in status.get('offers', []):
                if offer.get('state') in ('pending', 'offered', 'admitted'):
                    con.execute('''UPDATE agent_runtime_policy_hooks SET offer_state=?,updated_at=?
                        WHERE id=? AND instance_id=? AND generation=?''',
                        (offer['state'], db.now(), offer.get('id'), row['id'], row['generation']))
    except (OSError, RuntimeError, ValueError, TimeoutError):
        status = {'offers': []}
    # If the native tool completed before the kernel collector created the
    # offer, explicitly use the durable background context path once.
    for offer in status.get('offers', []):
        if offer.get('state') != 'pending':
            continue
        with db.connect() as con:
            hook = con.execute('''SELECT * FROM agent_runtime_policy_hooks WHERE id=? AND instance_id=?
                AND generation=? AND state='awaiting_user' AND offer_attempts<5''',
                (offer.get('id'), row['id'], row['generation'])).fetchone()
            finished = hook and con.execute("""SELECT 1 FROM instance_events WHERE instance_id=? AND generation=?
                AND session_id=? AND call_id=? AND kind='tool_result'""",
                (row['id'], row['generation'], hook['session_id'], hook['call_id'])).fetchone()
        if not hook or not finished:
            continue
        try:
            delivered = broker({'action': 'agent-instance-policy-feedback-deliver', 'instance_id': row['id'],
                'generation': row['generation'], 'domain_id': hook['domain_id'], 'feedback_id': hook['id']}, timeout=30)
            with db.connect() as con:
                con.execute('''UPDATE agent_runtime_policy_hooks SET offer_state=?,offer_attempts=offer_attempts+1,
                    updated_at=?,last_error=NULL WHERE id=?''',
                    (delivered.get('state', 'pending'), db.now(), hook['id']))
        except (OSError, RuntimeError, ValueError, TimeoutError) as error:
            with db.connect() as con:
                con.execute('''UPDATE agent_runtime_policy_hooks SET offer_attempts=offer_attempts+1,last_error=?,updated_at=?
                    WHERE id=?''', (str(error)[:1000], db.now(), hook['id']))
    with db.connect() as con:
        pending = [dict(item) for item in con.execute('''SELECT * FROM agent_runtime_policy_hooks
            WHERE instance_id=? AND generation=? AND state='awaiting_user' AND offer_state='admitted' ORDER BY created_at''',
            (row['id'], row['generation'])).fetchall()]
        observations = [dict(item) for item in con.execute('''SELECT seq,session_id,call_id,detail_json FROM instance_events
            WHERE instance_id=? AND generation=? AND kind='bridge_observation' ORDER BY seq''',
            (row['id'], row['generation'])).fetchall()]
    for raw in pending:
        hook = _public(raw)
        for observation in observations:
            if observation['session_id'] != hook['session_id']:
                continue
            detail_json = json.loads(observation['detail_json'])
            if detail_json.get('bridge_type') != 'user.question.answered':
                continue
            evidence = _decision((detail_json.get('bridge_payload') or {}).get('text'), hook['id'])
            if not evidence:
                continue
            state = 'authorized' if evidence['decision'] == 'allow' else 'rejected'
            with db.connect() as con:
                con.execute('''UPDATE agent_runtime_policy_hooks SET state=?,grant_scope=?,user_event_seq=?,
                    user_evidence_json=?,updated_at=? WHERE id=? AND state='awaiting_user' ''',
                    (state, evidence['grant_scope'], observation['seq'], json.dumps(evidence, ensure_ascii=False), db.now(), hook['id']))
                db.audit(con, None, 'agent_runtime_policy_user_decision', 'runtime_session_user',
                         {'request_id': hook['id'], 'instance_id': row['id'], 'generation': row['generation'],
                          'session_id': hook['session_id'], 'decision': evidence['decision'], 'grant_scope': evidence['grant_scope']})
            break
    with db.connect() as con:
        authorized = [item['id'] for item in con.execute('''SELECT id FROM agent_runtime_policy_hooks
            WHERE instance_id=? AND generation=? AND state='authorized' ORDER BY created_at LIMIT 4''',
            (row['id'], row['generation']))]
    for ident in authorized:
        schedule(ident)


def schedule(ident):
    with _worker_lock:
        active = _workers.get(ident)
        if active and active.is_alive():
            return
        worker = threading.Thread(target=_worker, args=(ident,), name='runtime-policy-' + ident[-8:], daemon=True)
        _workers[ident] = worker
        worker.start()


def _worker(ident):
    try:
        process(ident)
    except Exception as error:
        with db.connect() as con:
            con.execute("UPDATE agent_runtime_policy_hooks SET state='failed',last_error=?,updated_at=? WHERE id=? AND state='processing'",
                        (str(error)[:1000], db.now(), ident))


def _apply(hook, proposal, operation):
    """Apply a verified same-domain append (tighten) or snapshot replace (expand)."""
    from . import controller
    row = store.get(hook['instance_id'])
    runtime = row.get('runtime') or {}
    if row.get('generation') != hook['generation'] or runtime.get('domain_id') != hook['domain_id']:
        raise ValueError('运行代次或执行域已变化')
    base = dsl.current(row['id'])
    if proposal['base_hash'] != base['document_hash'] or proposal['base_revision'] != base['revision']:
        raise ValueError('Agent DSL 已变化')
    if len(proposal['targets']) != 1 or proposal['targets'][0]['id'] != row['id']:
        raise ValueError('运行时策略只能绑定一个准确 Agent 执行域')
    mode = 'append' if hook['direction'] == 'tighten' else 'replace'
    if mode == 'append' and operation != 'add':
        raise ValueError('RQ4 通道只接受 ADD')
    application_key = digest({'runtime_request': hook['id'], 'proposal_id': proposal['id'], 'mode': mode})[:32]
    controller.close_runtime_gates([row])
    with db.connect() as con:
        con.execute("UPDATE instance_dsl_scopes SET phase='updating' WHERE scope_id=?", (row['id'],))
    try:
        target = proposal['targets'][0]
        result = broker({'action': 'agent-instance-dsl-' + mode, 'instance_id': row['id'],
            'generation': row['generation'], 'policy_hash': row['policy_hash'], 'base_dsl_hash': target['current_dsl_hash'],
            'dsl_documents': dsl.documents_for(row['id'], row['id'], proposal['documents']),
            'application_id': application_key, 'approval_refs': [hook['context_hash']]}, timeout=90)
        if (result.get('generation') != row['generation'] or result.get('dsl_hash') != target['next_dsl_hash']
                or result.get('pid') != target['pid'] or result.get('domain_id') != target['domain_id']
                or not result.get('policy_artifact', {}).get('loaded')):
            raise RuntimeError('同域策略更新回执不匹配，执行保持暂停')
        verification = {'loaded': True, 'same_domain': True, 'query_verified': None}
        if mode == 'replace':
            snapshot = result['policy_artifact'].get('snapshot')
            if (not isinstance(snapshot, dict) or not result.get('snapshot_id') or not result.get('policy_epoch')
                    or snapshot.get('snapshot_id') != result['snapshot_id']
                    or snapshot.get('epoch') != result['policy_epoch']
                    or snapshot.get('domain_id') != hook['domain_id']
                    or not re.fullmatch(r'[0-9a-f]{16}', str(snapshot.get('policy_digest', '')))):
                raise RuntimeError('扩权替换缺少一致的 ActPlane query 回读证明')
            verification.update(query_verified=True, policy_digest=snapshot['policy_digest'])
        dsl.record_receipt(row['id'], row['generation'], result)
        store.update(row['id'], runtime=result)
        with db.connect() as con:
            con.execute('''INSERT INTO instance_dsl_scopes VALUES(?,?,?,?,?,?) ON CONFLICT(scope_id) DO UPDATE SET
                documents_json=excluded.documents_json,document_hash=excluded.document_hash,revision=excluded.revision,
                phase='ready',updated_at=excluded.updated_at''',
                (row['id'], base['revision'] + 1, json.dumps(proposal['documents']), digest(proposal['documents']), 'ready', db.now()))
            application = {'id': application_key, 'request_id': hook['id'], 'mode': mode, 'state': 'applied',
                           'generation': row['generation'], 'domain_id': hook['domain_id'],
                           'snapshot_id': result.get('snapshot_id'), 'policy_epoch': result.get('policy_epoch'),
                           'verification': verification}
            con.execute("UPDATE instance_dsl_proposals SET state='applied',result_json=? WHERE id=?",
                        (json.dumps({**proposal['result'], 'application': application}), proposal['id']))
            db.audit(con, None, 'agent_runtime_policy_applied', 'runtime_policy_agent',
                     {'request_id': hook['id'], 'direction': hook['direction'], 'operation': operation,
                      'mode': mode, 'instance_id': row['id'], 'generation': row['generation'], 'domain_id': hook['domain_id']})
        controller.open_runtime_gate(store.get(row['id']))
        return application
    except Exception:
        store.update(row['id'], gate='paused')
        with db.connect() as con:
            con.execute("UPDATE instance_dsl_scopes SET phase='blocked' WHERE scope_id=?", (row['id'],))
        raise


def process(ident, provider=None):
    """Synchronously generate, compile, apply, and attest one authorized hook."""
    with db.connect() as con:
        changed = con.execute("UPDATE agent_runtime_policy_hooks SET state='processing',updated_at=? WHERE id=? AND state='authorized'",
                              (db.now(), ident)).rowcount
    if changed != 1:
        hook = detail(ident)
        if hook['state'] == 'applied':
            return hook
        raise ValueError('运行时策略请求尚未授权或已在处理')
    hook = detail(ident)
    try:
        generated, metadata = generate(hook, provider)
        base = dsl.current(hook['instance_id'])
        proposal = dsl.propose(hook['instance_id'], {'documents': generated['documents'],
            'base_hash': base['document_hash'], 'base_revision': base['revision'], 'request_key': 'runtime:' + ident})
        if proposal['state'] != 'pending':
            raise ValueError(proposal['result'].get('error') or '运行时 DSL 未通过实际后端编译')
        with db.connect() as con:
            con.execute("UPDATE agent_runtime_policy_hooks SET proposal_id=?,state='applying',updated_at=? WHERE id=?",
                        (proposal['id'], db.now(), ident))
        application = _apply(hook, proposal, generated['operation'])
        with db.connect() as con:
            con.execute("UPDATE agent_runtime_policy_hooks SET application_id=?,state='applied',updated_at=?,last_error=NULL WHERE id=?",
                        (application['id'], db.now(), ident))
            db.audit(con, None, 'agent_runtime_policy_candidate_generated', 'runtime_policy_agent',
                     {'request_id': ident, 'proposal_id': proposal['id'], 'direction': hook['direction'],
                      'operation': generated['operation'], 'provider': metadata.get('provider'), 'model': metadata.get('model')})
        return detail(ident)
    except Exception as error:
        with db.connect() as con:
            con.execute("UPDATE agent_runtime_policy_hooks SET state='failed',last_error=?,updated_at=? WHERE id=?",
                        (str(error)[:1000], db.now(), ident))
        raise
