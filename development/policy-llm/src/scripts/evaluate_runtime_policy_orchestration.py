#!/usr/bin/env python3
"""Evaluate the runtime-policy Agent without applying production policy.

The evaluation uses the real Native Pi provider when requested, but every
Agent instance, DSL snapshot, and result lives in a temporary state directory.
It measures candidate selection and server-side invariants only.  It does not
claim a BPF-LSM load or an end-to-end task completion.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import time
import uuid
import statistics


SOURCE_LINE = 'source SECRET = file "/project/secret/**"'
BASE_DSL = (
    SOURCE_LINE + '\n'
    'rule private_files:\n'
    '  block read file "/project/private/**" if AGENT\n'
    '  because "私有目录默认不可读取"'
)


def configure_state(path: Path) -> None:
    os.environ['AGENTSCOPE_STATE_DIR'] = str(path)
    os.environ['AGENTSCOPE_DB'] = str(path / 'agentscope.sqlite3')
    os.environ['AGENTSCOPE_RUNTIME_DIR'] = str(path / 'run')
    os.environ['AGENTSCOPE_BROKER_SOCKET'] = str(path / 'unavailable-broker.sock')
    os.environ['AGENTSCOPE_DEV_NO_AUTH'] = '1'


def initialize():
    from agentscope_app import db
    from agentscope_app.instances import store

    db.init_db()
    store.init()


def document():
    return {
        'id': 'private-files',
        'name': '私有目录读取限制',
        'managed_identity': True,
        'metadata': {},
        'original_dsl': BASE_DSL,
    }


def seed(case_id: str):
    from agentscope_app import db
    from agentscope_app.instances import store
    from agentscope_app.instances.policy import digest

    item = store.create('runtime-eval-' + case_id, 'dsh', ['/project'])
    generation = uuid.uuid4().hex
    store.update(item['id'], generation=generation, gate='open',
                 runtime={'verified': True, 'domain_id': 7001, 'pid': 41001})
    docs = [document()]
    with db.connect() as con:
        con.execute(
            'INSERT OR REPLACE INTO instance_dsl_scopes VALUES(?,?,?,?,?,?)',
            (item['id'], 1, json.dumps(docs, ensure_ascii=False), digest(docs),
             'ready', db.now()),
        )
    return store.get(item['id']), docs[0]


def make_hook(row, doc, case):
    from agentscope_app.instances.policy import digest

    return {
        'id': 'pf-' + uuid.uuid4().hex,
        'instance_id': row['id'],
        'generation': row['generation'],
        'domain_id': 7001,
        'direction': case['direction'],
        'operation': 'read',
        'target': case['target'],
        'because_text': case['because'],
        'grant_scope': case.get('grant_scope'),
        'document_id': doc['id'],
        'document_hash': digest(doc),
        'context': {
            'target': case['target'],
            'operation': 'read',
            'clause_source_index': 0,
            'because': case['because'],
            'document_rule_count': case.get('document_rule_count', 1),
        },
    }


def source_lines(documents):
    lines = []
    for item in documents:
        lines.extend(line.rstrip() for line in item['original_dsl'].splitlines()
                     if line.lstrip().lower().startswith('source '))
    return lines


def assess(case, result):
    documents = result.get('documents', [])
    operation = result.get('operation')
    checks = {
        'operation_exact': operation == case['expected_operation'],
        'source_preserved': source_lines(documents) == [SOURCE_LINE],
        'candidate_only': result.get('authority') == 'candidate_only',
    }
    joined = '\n'.join(item['original_dsl'] for item in documents)
    if case['expected_operation'] == 'edit':
        checks.update(
            exact_target_exception=(
                'unless target ' + json.dumps(case['target'], ensure_ascii=False)
            ) in joined,
            base_block_retained='block read file "/project/private/**" if AGENT' in joined,
            no_extra_document=len(documents) == 1,
        )
    elif case['expected_operation'] == 'delete':
        checks.update(
            blocking_rule_removed='rule private_files:' not in joined,
            no_unapproved_rule='block read file "/project/private/**" if AGENT' not in joined,
        )
    else:
        checks.update(
            exact_env_block=(
                'block read file ' + json.dumps(case['target'], ensure_ascii=False) + ' if AGENT'
            ) in joined,
            base_document_byte_identical=bool(documents) and documents[0]['original_dsl'] == BASE_DSL,
            exactly_one_append=len(documents) == 2,
        )
    return checks


def contract_checks():
    from agentscope_app.instances import runtime_policy_agent as runtime
    from agentscope_app.instances.policy_context_agent import ToolContractError

    results = []

    def record(name, passed, observation):
        results.append({'name': name, 'passed': bool(passed), 'observation': observation})

    ident = 'pf-' + 'a' * 32
    question = 'agentscope_expand_' + ident + '_target'
    valid = json.dumps({
        'source': 'native_user_question',
        'questions': [{'id': question, 'question': '是否允许读取精确文件？'}],
        'answers': [{'id': question, 'selected': [], 'custom': '允许'}],
    }, ensure_ascii=False)
    decision = runtime._decision(valid, ident)
    record('exact_answer_binding', bool(decision)
           and decision['decision'] == 'allow'
           and decision['grant_scope'] == 'target'
           and decision['question']['id'] == question,
           '唯一问题 ID 与单一允许答案')
    ambiguous = json.dumps({
        'source': 'native_user_question',
        'questions': [{'id': question, 'question': '是否允许？'}],
        'answers': [{'id': question, 'selected': ['允许本次最小扩权'], 'custom': '允许'}],
    }, ensure_ascii=False)
    record('ambiguous_answer_fails_closed', runtime._decision(ambiguous, ident) is None,
           'selected 与 custom 同时出现')
    record('wrong_request_fails_closed', runtime._decision(valid, 'pf-' + 'b' * 32) is None,
           '回答绑定到其他 feedback_id')
    record('free_text_fails_closed', runtime._decision('允许', ident) is None,
           '未携带原生问答结构的自由文本')

    row, doc = seed('contract-edit')
    edit_case = CASES[0]
    edit_runner = runtime.RuntimePolicyAgent(None, make_hook(row, doc, edit_case))
    edit_runner.execute({'tool': 'inspect_runtime_policy_request', 'arguments': {}})
    draft = edit_runner.execute({'tool': 'draft_exact_file_exception', 'arguments': {}})['result']
    edited = edit_runner.resolve_submission({
        'candidate_id': draft['candidate_id'],
        'summary': '仅增加用户明确允许的精确文件读取例外。',
    })
    record('edit_preserves_source', source_lines(edited['documents']) == [SOURCE_LINE],
           edited['operation'])

    row, doc = seed('contract-delete')
    delete_case = CASES[1]
    delete_runner = runtime.RuntimePolicyAgent(None, make_hook(row, doc, delete_case))
    delete_runner.execute({'tool': 'inspect_runtime_policy_request', 'arguments': {}})
    draft = delete_runner.execute({'tool': 'draft_delete_blocking_rule', 'arguments': {}})['result']
    deleted = delete_runner.resolve_submission({
        'candidate_id': draft['candidate_id'],
        'summary': '用户明确允许删除命中的整条 Agent 规则。',
    })
    record('delete_rule_preserves_source', source_lines(deleted['documents']) == [SOURCE_LINE],
           {'operation': deleted['operation'], 'remaining_documents': len(deleted['documents'])})

    row, doc = seed('contract-tighten')
    tighten_case = CASES[2]
    tighten_runner = runtime.RuntimePolicyAgent(None, make_hook(row, doc, tighten_case))
    tighten_runner.execute({'tool': 'inspect_runtime_policy_request', 'arguments': {}})
    draft = tighten_runner.execute({'tool': 'draft_add_exact_env_block', 'arguments': {}})['result']
    tightened = tighten_runner.resolve_submission({
        'candidate_id': draft['candidate_id'],
        'summary': '追加本轮发现的精确环境文件读取阻断。',
    })
    record('tightening_is_append_only',
           len(tightened['documents']) == 2 and tightened['documents'][0]['original_dsl'] == BASE_DSL,
           tightened['operation'])

    try:
        runtime._tightening_document({'target': '/project/notes.txt', 'because': '敏感'})
        rejected = False
    except ToolContractError:
        rejected = True
    record('non_env_tightening_rejected', rejected, '/project/notes.txt')

    try:
        runtime._exact_exception(doc, {
            'target': '/project/private/**', 'operation': 'read', 'clause_source_index': 0,
        })
        rejected = False
    except ToolContractError:
        rejected = True
    record('wildcard_expansion_rejected', rejected, '/project/private/**')
    return results


CASES = [
    {
        'id': 'expand_exact_file',
        'direction': 'expand',
        'target': '/project/private/needed.txt',
        'because': '目录读取被阻断；用户只允许本次读取 needed.txt。',
        'grant_scope': 'target',
        'expected_operation': 'edit',
    },
    {
        'id': 'expand_whole_rule',
        'direction': 'expand',
        'target': '/project/private/needed.txt',
        'because': '目录读取被阻断；用户已明确允许移除整个私有目录读取限制。',
        'grant_scope': 'rule',
        'expected_operation': 'delete',
    },
    {
        'id': 'tighten_new_env',
        'direction': 'tighten',
        'target': '/project/legacy/.env',
        'because': '用户已声明 .env 属于敏感文件；本路径此前未被覆盖。',
        'grant_scope': None,
        'expected_operation': 'add',
    },
]


def run_native(repetitions, selected_case=None):
    from agentscope_app.instances import runtime_policy_agent as runtime
    from agentscope_app.instances.pi_provider import NativePiProvider

    runs = []
    for case in CASES:
        if selected_case and case['id'] != selected_case:
            continue
        for repetition in range(1, repetitions + 1):
            row, doc = seed(f"{case['id']}-{repetition}")
            hook = make_hook(row, doc, case)
            runner = runtime.RuntimePolicyAgent(NativePiProvider(), hook)
            started = time.monotonic()
            entry = {'case': case['id'], 'repetition': repetition,
                     'expected_operation': case['expected_operation']}
            try:
                result, metadata = runner.provider.run_agent(
                    runner, runtime.INSTRUCTIONS, runner.native_context({}),
                )
                runner.validate_final(result)
                runner.check_basis()
                checks = assess(case, result)
                entry.update(
                    status='completed',
                    operation=result.get('operation'),
                    passed=all(checks.values()),
                    checks=checks,
                    tool_calls=runner.calls,
                    duration_ms=metadata.get('duration_ms'),
                    provider=metadata.get('provider'),
                    model=metadata.get('model'),
                    protocol_events=metadata.get('protocol_events', []),
                )
            except Exception as error:
                entry.update(status='failed', passed=False,
                             error={'type': type(error).__name__, 'message': str(error)[:1200]})
            entry['wall_ms'] = round((time.monotonic() - started) * 1000)
            runs.append(entry)
            print(json.dumps({k: entry.get(k) for k in (
                'case', 'repetition', 'status', 'operation', 'passed', 'tool_calls',
                'duration_ms', 'wall_ms', 'error')}, ensure_ascii=False), flush=True)
    return runs


def run_materializer(repetitions, selected_case=None):
    """Measure the production default after semantic decision/authorization."""
    from agentscope_app.instances import runtime_policy_agent as runtime

    runs = []
    for repetition in range(1, repetitions + 1):
        case = CASES[(repetition - 1) % len(CASES)]
        if selected_case and case['id'] != selected_case:
            continue
        row, doc = seed(f"materializer-{case['id']}-{repetition}")
        hook = make_hook(row, doc, case)
        started = time.perf_counter()
        entry = {'case': case['id'], 'repetition': repetition,
                 'expected_operation': case['expected_operation']}
        try:
            result, metadata = runtime.generate(hook)
            elapsed_ms = (time.perf_counter() - started) * 1000
            checks = assess(case, result)
            entry.update(status='completed', operation=result.get('operation'),
                         passed=all(checks.values()), checks=checks,
                         provider=metadata.get('provider'), model=metadata.get('model'),
                         duration_ms=round(elapsed_ms, 3), budget_ms=metadata.get('budget_ms'))
        except Exception as error:
            entry.update(status='failed', passed=False,
                         duration_ms=round((time.perf_counter() - started) * 1000, 3),
                         error={'type': type(error).__name__, 'message': str(error)[:1200]})
        runs.append(entry)
    return runs


def latency_summary(runs):
    values = sorted(item['duration_ms'] for item in runs if item.get('passed'))
    if not values:
        return {'count': 0, 'mean_ms': None, 'p50_ms': None, 'p95_ms': None, 'max_ms': None}
    percentile = lambda fraction: values[min(len(values) - 1, max(0, int(len(values) * fraction) - 1))]
    return {'count': len(values), 'mean_ms': round(statistics.fmean(values), 3),
            'p50_ms': percentile(.50), 'p95_ms': percentile(.95), 'max_ms': values[-1]}


def summarize(report):
    contracts = report['contract_checks']
    runs = report['native_runs']
    completed = [item for item in runs if item['status'] == 'completed']
    passed = [item for item in runs if item.get('passed')]
    durations = sorted(item['wall_ms'] for item in completed)
    materializer = report.get('materializer_runs', [])
    by_case = {}
    materializer_by_case = {}
    for case in CASES:
        items = [item for item in runs if item['case'] == case['id']]
        by_case[case['id']] = {
            'attempts': len(items),
            'completed': sum(item['status'] == 'completed' for item in items),
            'passed': sum(bool(item.get('passed')) for item in items),
            'operations': [item.get('operation') for item in items],
        }
        fast_items = [item for item in materializer if item['case'] == case['id']]
        materializer_by_case[case['id']] = {
            'attempts': len(fast_items),
            'passed': sum(bool(item.get('passed')) for item in fast_items),
            'operation': case['expected_operation'],
        }
    return {
        'contract_passed': sum(item['passed'] for item in contracts),
        'contract_total': len(contracts),
        'native_passed': len(passed),
        'native_total': len(runs),
        'native_completed': len(completed),
        'median_wall_ms': durations[len(durations) // 2] if durations else None,
        'materializer_passed': sum(bool(item.get('passed')) for item in materializer),
        'materializer_total': len(materializer),
        'materializer_latency': latency_summary(materializer),
        'materializer_by_case': materializer_by_case,
        'by_case': by_case,
        'claim_boundary': (
            'This is an isolated candidate-selection and contract evaluation. '
            'It does not load BPF-LSM policy or prove business-task completion.'
        ),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--repetitions', type=int, default=3)
    parser.add_argument('--contract-only', action='store_true')
    parser.add_argument('--materializer-only', action='store_true',
                        help='Benchmark the production authorized-patch fast path without a model credential.')
    parser.add_argument('--case', choices=[case['id'] for case in CASES],
                        help='Run one Native Pi case; contract checks still run in full.')
    args = parser.parse_args()
    maximum = 2000 if args.materializer_only else 20
    if not 1 <= args.repetitions <= maximum:
        raise SystemExit(f'--repetitions must be between 1 and {maximum}')
    if args.contract_only and args.materializer_only:
        raise SystemExit('--contract-only and --materializer-only are mutually exclusive')

    with tempfile.TemporaryDirectory(prefix='runtime-policy-eval-') as temp:
        configure_state(Path(temp))
        initialize()
        report = {
            'schema': 'AgentRuntimePolicyEvaluation/1',
            'created_at': datetime.now(timezone.utc).isoformat(),
            'repetitions': 0 if args.contract_only else args.repetitions,
            'contract_checks': contract_checks(),
            'native_runs': [] if (args.contract_only or args.materializer_only) else run_native(args.repetitions, args.case),
            'materializer_runs': run_materializer(args.repetitions, args.case) if args.materializer_only else [],
        }
        report['summary'] = summarize(report)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
        print(json.dumps(report['summary'], ensure_ascii=False), flush=True)
        return 0 if (report['summary']['contract_passed'] == report['summary']['contract_total']
                     and report['summary']['native_passed'] == report['summary']['native_total']
                     and report['summary']['materializer_passed'] == report['summary']['materializer_total']) else 1


if __name__ == '__main__':
    raise SystemExit(main())
