"""Durable operator-decision receipts back to the originating DSH session.

The native Agent never approves its own policy.  An authenticated control-plane
decision creates this outbox record; the Broker may only deliver the frozen
receipt to the exact runtime Hook session and generation that produced the
candidate.
"""
from __future__ import annotations

import json
import uuid

from .. import db
from ..broker_client import call as broker
from . import store
from .policy import digest


SCHEMA='''
CREATE TABLE IF NOT EXISTS policy_confirmation_backfills(
 id TEXT PRIMARY KEY,approval_id TEXT NOT NULL,phase TEXT NOT NULL,
 instance_id TEXT NOT NULL,generation TEXT NOT NULL,policy_hash TEXT NOT NULL,domain_id INTEGER NOT NULL,
 session_id TEXT NOT NULL,call_id TEXT,candidate_hash TEXT NOT NULL,
 approval_hash TEXT,message_json TEXT NOT NULL,message_hash TEXT NOT NULL,
 state TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,last_error TEXT,
 created_at TEXT NOT NULL,offered_at TEXT,admitted_at TEXT,
 UNIQUE(approval_id,phase));
CREATE INDEX IF NOT EXISTS policy_confirmation_backfills_pending
 ON policy_confirmation_backfills(instance_id,generation,state);
'''

PHASES={'approved','applied','rejected'}


def init(con):con.executescript(SCHEMA)


def _load(row):
    value=dict(row);value['message']=json.loads(value.pop('message_json'))
    return value


def _binding(row):
    if row.get('scope_type')!='agent':return None
    records=[record for record in row.get('configuration_records',[])
             if record.get('origin')=='runtime_assistant' and record.get('runtime_trigger')]
    if len(records)!=1:return None
    trigger=records[0]['runtime_trigger'];session_id=trigger.get('selected_session_id')
    if (trigger.get('instance_id')!=row.get('scope_id') or not isinstance(session_id,str) or not session_id
            or not isinstance(trigger.get('generation'),str) or not trigger['generation']
            or type((trigger.get('binding') or {}).get('domain_id')) is not int):return None
    return records[0],trigger


def _message(row,record,trigger,phase,approval_hash):
    labels={'approved':'已确认，等待加载','applied':'已加载并核验','rejected':'已拒绝'}
    guidance={
        'approved':'用户已确认这项最小权限变更，但内核策略尚未加载；加载回执到达前不要重试原操作。',
        'applied':'用户确认的最小权限变更已经加载并完成控制面回读；可以重新尝试原操作。',
        'rejected':'用户拒绝了这项权限变更；保持当前策略，不要绕过限制。'}
    return {'schema':'AgentScopePolicyDecisionBackfill/1','phase':phase,'status':labels[phase],
            'policy_name':record.get('name') or row.get('name') or '运行时权限变更',
            'scope':'当前 Agent 执行域的全部会话','origin_session_id':trigger['selected_session_id'],
            'origin_call_id':trigger.get('selected_call_id'),'candidate_hash':row['candidate_hash'],
            'approval_hash':approval_hash,'guidance':guidance[phase]}


def enqueue(row,phase,approval_hash=None):
    """Persist and immediately attempt one exact-session backfill."""
    if phase not in PHASES:raise ValueError('不支持的确认回填阶段')
    bound=_binding(row)
    if not bound:return None
    record,trigger=bound;message=_message(row,record,trigger,phase,approval_hash)
    request_hash=digest(message)
    with db.connect() as con:
        old=con.execute('SELECT * FROM policy_confirmation_backfills WHERE approval_id=? AND phase=?',
                        (row['id'],phase)).fetchone()
        if old:
            if old['message_hash']!=request_hash:raise ValueError('确认回填内容已变化')
            ident=old['id']
        else:
            ident='pb-'+uuid.uuid4().hex
            con.execute('INSERT INTO policy_confirmation_backfills VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (ident,row['id'],phase,row['scope_id'],trigger['generation'],trigger['policy_hash'],trigger['binding']['domain_id'],
                 trigger['selected_session_id'],trigger.get('selected_call_id'),row['candidate_hash'],approval_hash,
                 json.dumps(message,ensure_ascii=False),request_hash,'pending',0,None,db.now(),None,None))
            db.audit(con,None,'policy_confirmation_backfill_queued','authenticated_operator',
                     {'approval_id':row['id'],'phase':phase,'instance_id':row['scope_id'],'session_id':trigger['selected_session_id']})
    try:reconcile_one(ident)
    except (OSError,RuntimeError,ValueError,TimeoutError) as error:
        with db.connect() as con:
            con.execute("UPDATE policy_confirmation_backfills SET state='failed',attempts=attempts+1,last_error=? WHERE id=?",
                        (str(error)[:1000],ident))
    return detail(ident)


def detail(ident):
    with db.connect() as con:row=con.execute('SELECT * FROM policy_confirmation_backfills WHERE id=?',(ident,)).fetchone()
    if not row:raise ValueError('确认回填不存在')
    return _load(row)


def for_approval(approval_id):
    with db.connect() as con:
        rows=con.execute('SELECT * FROM policy_confirmation_backfills WHERE approval_id=? ORDER BY rowid',
                         (approval_id,)).fetchall()
    return [{k:value.get(k) for k in ('id','phase','state','attempts','last_error','created_at','offered_at','admitted_at')}
            for value in map(_load,rows)]


def reconcile_one(ident):
    item=detail(ident);row=store.get(item['instance_id']);runtime=row.get('runtime') or {}
    if (row.get('generation')!=item['generation'] or row.get('policy_hash')!=item['policy_hash']
            or runtime.get('domain_id')!=item['domain_id']
            or row.get('gate') not in ('open','paused')):
        with db.connect() as con:
            con.execute("UPDATE policy_confirmation_backfills SET state='stale',last_error=? WHERE id=?",
                        ('原 DSH 运行代次、执行域或连接状态已经变化，未回填到其他会话',ident))
        return detail(ident)
    status=broker({'action':'agent-instance-policy-backfill-offer','instance_id':item['instance_id'],
        'generation':item['generation'],'domain_id':item['domain_id'],
        'offer':{'id':item['id'],'session_id':item['session_id'],'message':item['message']}},timeout=3)
    result=broker({'action':'agent-instance-policy-backfill-deliver','instance_id':item['instance_id'],
        'generation':item['generation'],'domain_id':item['domain_id'],'backfill_id':item['id']},timeout=30)
    state=result.get('state',status.get('state','pending'))
    if state not in ('pending','offered','admitted'):raise RuntimeError('确认回填返回了未知状态')
    with db.connect() as con:
        con.execute('''UPDATE policy_confirmation_backfills SET state=?,attempts=attempts+1,last_error=NULL,
            offered_at=CASE WHEN ? IN ('offered','admitted') THEN COALESCE(offered_at,?) ELSE offered_at END,
            admitted_at=CASE WHEN ?='admitted' THEN COALESCE(admitted_at,?) ELSE admitted_at END WHERE id=?''',
            (state,state,db.now(),state,db.now(),ident))
    return detail(ident)


def reconcile(row=None,limit=20):
    where="state IN ('pending','offered','failed') AND attempts<20"
    args=[]
    if row:
        where+=' AND instance_id=? AND generation=?';args.extend((row['id'],row.get('generation')))
    with db.connect() as con:
        ids=[value['id'] for value in con.execute(
            'SELECT id FROM policy_confirmation_backfills WHERE '+where+' ORDER BY created_at LIMIT ?',(*args,limit))]
    for ident in ids:
        try:reconcile_one(ident)
        except (OSError,RuntimeError,ValueError,TimeoutError) as error:
            with db.connect() as con:
                con.execute("UPDATE policy_confirmation_backfills SET state='failed',attempts=attempts+1,last_error=? WHERE id=?",
                            (str(error)[:1000],ident))
    return {'count':len(ids)}
