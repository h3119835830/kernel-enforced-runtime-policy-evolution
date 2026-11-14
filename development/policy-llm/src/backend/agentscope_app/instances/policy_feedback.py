"""Evidence-bound kernel feedback for global immutable policy evolution.

The Hook never grants access.  It binds a real kernel denial to one native
tool call, prepares at most one pending global snapshot candidate, and asks the
native bridge to inject a typed context message.  The candidate still needs an
authenticated operator activation and the normal global rollout barrier.
"""
from __future__ import annotations

import json
import re
import uuid

from .. import db
from ..broker_client import call as broker
from . import policy_evolution as evolution
from .policy import digest


SCHEMA='''
CREATE TABLE IF NOT EXISTS global_policy_feedback_hooks(
 id TEXT PRIMARY KEY,instance_id TEXT NOT NULL,generation TEXT NOT NULL,
 kernel_event_id INTEGER NOT NULL UNIQUE,session_id TEXT,call_id TEXT,
 policy_snapshot_id INTEGER,policy_epoch INTEGER,source_rule_uid TEXT,
 source_rule_hash TEXT,operation TEXT,target TEXT,context_json TEXT NOT NULL,
 context_hash TEXT NOT NULL,candidate_id TEXT,trace_id TEXT,state TEXT NOT NULL,
 offer_state TEXT NOT NULL,offer_attempts INTEGER NOT NULL DEFAULT 0,
 last_error TEXT,created_at TEXT NOT NULL,offered_at TEXT,admitted_at TEXT);
CREATE INDEX IF NOT EXISTS global_policy_feedback_by_instance
 ON global_policy_feedback_hooks(instance_id,generation,kernel_event_id);
CREATE INDEX IF NOT EXISTS global_policy_feedback_by_candidate
 ON global_policy_feedback_hooks(candidate_id);
'''

FILE_OPS={'write','file_write','open_write','truncate','create'}
CLAUSE_RE=re.compile(r'^(?P<indent>\s*)(?P<effect>block|kill|notify)\s+(?P<op>[a-z_]+)\s+(?P<kind>file|endpoint|exec)\s+',re.I)


def init(con):con.executescript(SCHEMA)


def _load(value):return json.loads(value)


def _public(row):
    value=dict(row);value['context']=_load(value.pop('context_json'))
    return value


def list_hooks(limit=100):
    with db.connect() as con:
        rows=con.execute('SELECT * FROM global_policy_feedback_hooks ORDER BY created_at DESC LIMIT ?',
                         (limit,)).fetchall()
    return {'hooks':[_public(row) for row in rows]}


def detail(ident):
    with db.connect() as con:row=con.execute('SELECT * FROM global_policy_feedback_hooks WHERE id=?',(ident,)).fetchone()
    if not row:raise ValueError('策略反馈 Hook 不存在')
    return _public(row)


def binding(kernel_event_id,instance_id=None,generation=None):
    with db.connect() as con:
        row=con.execute('''SELECT id,candidate_id,trace_id,state,offer_state,admitted_at
            FROM global_policy_feedback_hooks WHERE kernel_event_id=?
              AND (? IS NULL OR instance_id=?) AND (? IS NULL OR generation=?)''',
            (kernel_event_id,instance_id,instance_id,generation,generation)).fetchone()
    if not row:return None
    value=dict(row)
    value['feedback_delivered']=value['offer_state']=='admitted'
    return value


def _symbol(con,instance_id,generation,snapshot_id,kernel_rule_uid):
    rows=con.execute('''SELECT expected_json FROM global_policy_activation_receipts
        WHERE instance_id=? AND generation=? AND new_snapshot_id=? AND status='verified'
        ORDER BY updated_at DESC''',(instance_id,generation,snapshot_id)).fetchall()
    for row in rows:
        for symbol in _load(row['expected_json']).get('rule_symbols',[]):
            if str(symbol.get('rule_uid'))==str(kernel_rule_uid):return symbol
    return None


def _clause_operation(value):
    value=str(value or '').lower()
    return 'write' if value in FILE_OPS else value


def exact_file_exception(rule,symbol,event):
    """Return a conservative EDIT rule for the common exact-file recovery.

    We only touch the compiler-identified clause in a runtime-layer rule.  An
    existing exception or an ambiguous/mismatched clause is left for manual
    review instead of widening it heuristically.
    """
    target=event.get('target');operation=_clause_operation(event.get('op'))
    if operation!='write' or not isinstance(target,str) or not target.startswith('/'):
        raise ValueError('当前阻断不是可安全生成精确文件例外的写入操作')
    if len(target.encode())>=64 or any(ch in target for ch in ('\x00','\r','\n','*','?','[')):
        raise ValueError('目标路径超出 V1 精确路径例外能力')
    index=symbol.get('clause_source_index')
    if type(index) is not int or index<0:raise ValueError('内核规则缺少稳定的源子句索引')
    lines=rule['dsl'].splitlines();clauses=[]
    for offset,line in enumerate(lines):
        matched=CLAUSE_RE.match(line)
        if matched:clauses.append((offset,matched))
    if index>=len(clauses):raise ValueError('源规则已变化，无法定位命中子句')
    offset,matched=clauses[index]
    if matched.group('kind').lower()!='file' or _clause_operation(matched.group('op'))!='write':
        raise ValueError('内核操作与源规则子句不一致')
    if re.search(r'\bunless\s+target\b',lines[offset],re.I):
        raise ValueError('命中子句已有目标例外，不能自动合并为更宽模式')
    quoted=json.dumps(target,ensure_ascii=False)
    lines[offset]=lines[offset].rstrip()+' unless target '+quoted
    return {'title':rule['title']+'（精确文件例外）','dsl':'\n'.join(lines)}


def _context(row,raw,event,projected,state,runtime,symbol,rule):
    return {'schema':'GlobalPolicyFeedbackHook/1','instance_id':row['id'],'generation':raw['generation'],
        'session_id':projected.get('session_id'),'call_id':projected.get('call_id'),
        'execution':{k:(row.get('runtime') or {}).get(k) for k in ('host_id','boot_id','pid','start_ticks','domain_id')},
        'kernel_event':{k:event.get(k) for k in ('event_id','policy_snapshot_id','policy_epoch','policy_digest','rule_uid','op','target','blocked','killed')},
        'source_rule':{'rule_uid':rule.get('rule_uid') if rule else symbol.get('source_rule_uid') if symbol else None,
            'rule_hash':rule.get('rule_hash') if rule else None,'layer':rule.get('layer') if rule else None,
            'title':rule.get('title') if rule else None,'clause_source_index':symbol.get('clause_source_index') if symbol else None},
        'global_state':{'state_revision':state['state_revision'],'baseline_version_id':state['current_baseline_version_id'],
            'runtime_version_id':runtime['id'],'snapshot_id':runtime['snapshot_id']},
        'scope':'global; all controlled domains share the activated result',
        'authority':'kernel fact and trusted tool tag; candidate is not authorization'}


def _offer(row,hook):
    context=hook['context'];event=context['kernel_event'];candidate_id=hook.get('candidate_id')
    because=context['source_rule'].get('title') or '命中当前全局策略'
    fact={'feedback_id':hook['id'],'operation':event.get('op'),'target':event.get('target'),
        'because':because,'policy_snapshot_id':event.get('policy_snapshot_id'),
        'policy_epoch':event.get('policy_epoch'),'source_rule_uid':context['source_rule'].get('rule_uid'),
        'candidate_id':candidate_id,'candidate_pending':bool(candidate_id),'global_scope':True,
        'automatic_apply':False}
    result=broker({'action':'agent-instance-policy-feedback-offer','instance_id':row['id'],
        'generation':row['generation'],'domain_id':(row.get('runtime') or {}).get('domain_id'),
        'offer':{'id':hook['id'],'session_id':hook['session_id'],'call_id':hook['call_id'],'event':fact}},timeout=3)
    with db.connect() as con:
        con.execute('''UPDATE global_policy_feedback_hooks SET offer_state=?,offer_attempts=offer_attempts+1,
            offered_at=COALESCE(offered_at,?),last_error=CASE WHEN state='needs_review' THEN last_error ELSE NULL END
            WHERE id=?''',
            (result.get('state','pending'),db.now(),hook['id']))


def reconcile(row):
    """Reconcile native context receipts; missing bridges remain visibly pending."""
    with db.connect() as con:
        retry_ids=[item['id'] for item in con.execute('''SELECT id FROM global_policy_feedback_hooks
            WHERE instance_id=? AND generation=? AND session_id IS NOT NULL AND call_id IS NOT NULL
              AND offer_state IN ('not_offered','failed') AND offer_attempts<5 ORDER BY created_at LIMIT 20''',
            (row['id'],row['generation']))]
    for ident in retry_ids:
        try:_offer(row,detail(ident))
        except (OSError,RuntimeError,ValueError,TimeoutError) as failure:
            with db.connect() as con:
                con.execute("UPDATE global_policy_feedback_hooks SET offer_state='failed',offer_attempts=offer_attempts+1,last_error=? WHERE id=?",
                            (str(failure)[:1000],ident))
    try:
        result=broker({'action':'agent-instance-policy-feedback-status','instance_id':row['id'],
            'generation':row['generation'],'domain_id':(row.get('runtime') or {}).get('domain_id')},timeout=3)
    except (OSError,RuntimeError,ValueError,TimeoutError):return
    with db.connect() as con:
        for offer in result.get('offers',[]):
            state=offer.get('state')
            if state not in ('pending','offered','admitted'):continue
            con.execute('''UPDATE global_policy_feedback_hooks SET offer_state=?,admitted_at=CASE WHEN ?='admitted'
                THEN COALESCE(admitted_at,?) ELSE admitted_at END,
                last_error=CASE WHEN state='needs_review' THEN last_error ELSE NULL END
                WHERE id=? AND instance_id=? AND generation=?''',
                (state,state,db.now(),offer.get('id'),row['id'],row['generation']))
    # The native tool may have polled commands before the three-second kernel
    # collector created its offer. Once the matching tool result is durable,
    # use the native context channel (not a user prompt) as the race-free path.
    for offer in result.get('offers',[]):
        if offer.get('state')!='pending':continue
        with db.connect() as con:
            hook=con.execute('''SELECT * FROM global_policy_feedback_hooks WHERE id=? AND instance_id=?
                AND generation=? AND offer_attempts<5''',(offer.get('id'),row['id'],row['generation'])).fetchone()
            finished=hook and con.execute("""SELECT 1 FROM instance_events WHERE instance_id=? AND generation=?
                AND session_id=? AND call_id=? AND kind='tool_result'""",
                (row['id'],row['generation'],hook['session_id'],hook['call_id'])).fetchone()
        if not hook or not finished:continue
        try:
            delivered=broker({'action':'agent-instance-policy-feedback-deliver','instance_id':row['id'],
                'generation':row['generation'],'domain_id':(row.get('runtime') or {}).get('domain_id'),
                'feedback_id':hook['id']},timeout=30)
            state=delivered.get('state','pending')
            with db.connect() as con:
                con.execute('''UPDATE global_policy_feedback_hooks SET offer_state=?,offer_attempts=offer_attempts+1,
                    admitted_at=CASE WHEN ?='admitted' THEN COALESCE(admitted_at,?) ELSE admitted_at END,
                    last_error=CASE WHEN state='needs_review' THEN last_error ELSE NULL END
                    WHERE id=?''',(state,state,db.now(),hook['id']))
        except (OSError,RuntimeError,ValueError,TimeoutError) as failure:
            with db.connect() as con:
                con.execute("UPDATE global_policy_feedback_hooks SET offer_attempts=offer_attempts+1,last_error=? WHERE id=?",
                            (str(failure)[:1000],hook['id']))


def capture(row,kernel_event_ids):
    """Capture newly persisted kernel events and deliver eligible feedback."""
    if not kernel_event_ids:return {'captured':0,'offered':0}
    from . import sessions,dsl_policy
    captured=[]
    saved=dsl_policy.receipt(row['id'],row['generation'])
    for kernel_event_id in kernel_event_ids:
        with db.connect() as con:
            raw=con.execute('SELECT * FROM instance_kernel_events WHERE id=? AND instance_id=? AND generation=?',
                            (kernel_event_id,row['id'],row['generation'])).fetchone()
            if not raw or con.execute('SELECT 1 FROM global_policy_feedback_hooks WHERE kernel_event_id=?',(kernel_event_id,)).fetchone():continue
            raw=dict(raw);event=_load(raw['event_json'])
            if event.get('event')!='taint_violation' or not (event.get('blocked') or event.get('killed')):continue
            projected=sessions.project_kernel(row,saved,raw,include_feedback=False)
            # Agent/System DSL hits have their own lifecycle.  They must never
            # be re-described as a global-runtime candidate.
            matched_refs={item.get('source_ref') for item in projected.get('source_refs',[])}
            if matched_refs and any(record.get('source_ref') in matched_refs
                for record in dsl_policy.policy_records(saved['artifact']) if record.get('scope_id') in (row['id'],'system')):
                continue
            state=evolution._state(con);runtime=evolution._runtime(state['current_runtime_version_id'],con)
            snapshot_id=event.get('policy_snapshot_id');symbol=None;rule=None;hook_state='needs_review';error=None
            if projected.get('attribution')!='trusted_tool_tag':hook_state='unattributed'
            elif snapshot_id!=runtime['snapshot_id']:hook_state='stale_snapshot'
            else:
                symbol=_symbol(con,row['id'],row['generation'],snapshot_id,event.get('rule_uid'))
                if not symbol:hook_state='unresolved_rule_symbol'
                else:
                    source_uid=symbol.get('source_rule_uid')
                    rules=[*evolution._baseline(state['current_baseline_version_id'],con)['rules'],*runtime['rules']]
                    rule=next((item for item in rules if item['rule_uid']==source_uid),None)
                    if not rule:hook_state='unresolved_source_rule'
                    elif rule['layer']!='runtime':hook_state='protected_baseline'
                    else:hook_state='planning'
            context=_context(row,raw,event,projected,state,runtime,symbol,rule)
            ident='pf-'+uuid.uuid4().hex;context_hash=digest(context)
            con.execute('''INSERT INTO global_policy_feedback_hooks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (ident,row['id'],row['generation'],kernel_event_id,projected.get('session_id'),projected.get('call_id'),
                 snapshot_id,event.get('policy_epoch'),symbol.get('source_rule_uid') if symbol else None,
                 rule.get('rule_hash') if rule else None,event.get('op'),event.get('target'),json.dumps(context,ensure_ascii=False),
                 context_hash,None,None,hook_state,'not_offered',0,error,db.now(),None,None))
        hook=detail(ident)
        if hook_state=='planning':
            try:
                operation={'op':'edit','rule_uid':rule['rule_uid'],'expected_rule_hash':rule['rule_hash'],
                           'rule':exact_file_exception(rule,symbol,event)}
                candidate=evolution.create_candidate({'expected_version':state['state_revision'],
                    'base_runtime_version':runtime['id'],'operations':[operation],
                    'request_key':'feedback-'+ident,
                    'source':{'program_name':row.get('name') or row.get('agent_type') or '受控 Agent',
                        'executable_path':(row.get('runtime') or {}).get('executable'),
                        'control_status':'内核阻断反馈；全局候选待人工确认','feedback_hook_id':ident,
                        'instance_id':row['id'],'generation':row['generation'],'session_id':hook.get('session_id'),
                        'call_id':hook.get('call_id'),'blocked_target':event.get('target')}})
                with db.connect() as con:
                    con.execute("UPDATE global_policy_feedback_hooks SET candidate_id=?,trace_id=?,state='candidate_pending' WHERE id=?",
                                (candidate['id'],candidate['trace_id'],ident))
                    evolution._event(con,candidate['trace_id'],'kernel_feedback_hook','accepted',
                        {'feedback_hook_id':ident,'kernel_event_id':kernel_event_id,'context_hash':context_hash,
                         'candidate_requires_operator_confirmation':True,'global_scope':True})
                hook=detail(ident)
            except (OSError,RuntimeError,ValueError,TimeoutError) as failure:
                with db.connect() as con:
                    con.execute("UPDATE global_policy_feedback_hooks SET state='needs_review',last_error=? WHERE id=?",
                                (str(failure)[:1000],ident))
                hook=detail(ident)
        if hook.get('session_id') and hook.get('call_id'):
            try:_offer(row,hook)
            except (OSError,RuntimeError,ValueError,TimeoutError) as failure:
                with db.connect() as con:
                    con.execute("UPDATE global_policy_feedback_hooks SET offer_state='failed',offer_attempts=offer_attempts+1,last_error=? WHERE id=?",
                                (str(failure)[:1000],ident))
        captured.append(ident)
    reconcile(row)
    return {'captured':len(captured),'offered':sum(detail(i)['offer_state'] in ('pending','offered','admitted') for i in captured),
            'hook_ids':captured}
