"""Explicit application plans over independently approved configuration deltas.

Approval objects and receipts stay immutable. A plan binds the chosen receipts,
unchanged material, current baseline, combined documents and current targets.
Only its separate application confirmation may load that complete set.
"""
import json
import uuid
from fastapi import HTTPException
from .. import db
from . import dsl_policy as dsl,store,template_configurations as configurations
from .policy import digest
from .system_policy import lifecycle

SCHEMA='''CREATE TABLE IF NOT EXISTS policy_application_sets(
 id TEXT PRIMARY KEY,request_key TEXT UNIQUE NOT NULL,request_hash TEXT NOT NULL,
 proposal_id TEXT NOT NULL UNIQUE,items_json TEXT NOT NULL,proof_json TEXT NOT NULL,
 plan_hash TEXT NOT NULL,mode TEXT NOT NULL,state TEXT NOT NULL,result_json TEXT,
 created_at TEXT NOT NULL);'''

def init(con):con.executescript(SCHEMA)

def load(ident):
    with db.connect() as con:row=con.execute('SELECT * FROM policy_application_sets WHERE id=?',(ident,)).fetchone()
    if not row:raise HTTPException(404,'加载计划不存在')
    row=dict(row)
    for key in ('items','proof','result'):
        row[key]=json.loads(row.pop(key+'_json')) if row[key+'_json'] else None
    return row

def _selection(items):
    from . import approval_decisions as decisions,approval_recovery as recovery
    from . import template_catalog,workspace_references
    if not items or len(items)>20 or len({r['id'] for r in items})!=len(items):raise ValueError('请选择 1 至 20 条不同的已批准策略')
    selected=[];materials={};scope=None;units=set()
    saved=decisions.receipts()
    for chosen in sorted(items,key=lambda row:row['id']):
        p=recovery.load(chosen['id']);receipt=saved.get(p['id'])
        if not receipt or receipt['state']!='approved' or receipt['approval_hash']!=chosen['approval_hash'] or p['proposal_hash']!=chosen['candidate_hash']:
            raise ValueError('所选策略缺少匹配的有效批准回执')
        approved_basis=json.loads(receipt['basis_json'])
        if digest(approved_basis)!=receipt['approval_hash'] or approved_basis.get('candidate_hash')!=p['proposal_hash'] or approved_basis.get('id')!=p['id']:
            raise ValueError('批准回执的原始内容绑定不一致')
        if p['state']!='pending' or p['request_key'].startswith('application:'):raise ValueError('策略已处理或正在加载')
        from .individual_approvals import completed
        if not completed(p) or not recovery.completed(p):raise ValueError('策略来源绑定尚未完成')
        if scope is None:scope=p['scope_id']
        if p['scope_id']!=scope:raise ValueError('同一加载计划只能选择同一 Agent 或同一系统范围')
        if any(d.get('generation_binding') for d in p['documents']):raise ValueError('运行事件候选不能跨代次复用，请重新生成')
        with db.connect() as con:binding=con.execute('SELECT selections_json FROM template_configuration_proposals WHERE proposal_id=?',(p['id'],)).fetchone()
        bindings=json.loads(binding[0]) if binding else []
        if len(bindings)!=1:raise ValueError('联合加载目前要求每条为独立模板配置审批')
        unit=bindings[0]
        if unit['id'] in units:raise ValueError('同一配置选择了重叠的审批版本')
        units.add(unit['id']);row=configurations.load(unit['id'])
        if row['scope_id']!=scope or row['archived'] or row['revision']!=unit['revision'] or digest(row['document'])!=unit['document_hash'] or digest(template_catalog.get(row['template_id'],row['template_version']))!=row['template_hash']:
            raise ValueError('配置或模板已更新，不能沿用原批准')
        if row['scope']!=('system' if scope=='system' else 'agent'):raise ValueError('局部配置不能扩大到整个执行域')
        from .template_support import ensure_applicable
        ensure_applicable(template_catalog.get(row['template_id'],row['template_version']),row['effect'],removing=unit.get('operation')=='disable')
        configurations.verify_current(row,read_source=False)
        if unit.get('operation','apply')!='disable':
            for source in row.get('source_reads') or ([row['source_read']] if row.get('source_read') else []):
                key=(scope,source['id'])
                if key not in materials:materials[key]=workspace_references.verify_for_application(scope,source['id'])
                if materials[key]['original_snapshot_hash']!=source['snapshot_hash']:raise ValueError('批准的资料来源不一致')
        selected.append((p,unit,row,receipt))
    return scope,selected,[materials[key] for key in sorted(materials)]

def _proof(items):
    from . import approval_recovery as recovery
    scope,selected,materials=_selection(items)
    base=dsl.current(scope)
    if base['phase']!='ready':raise ValueError('上次加载尚未恢复，不能创建新加载计划')
    documents={d['id']:d for d in base['documents']}
    for p,unit,row,_ in selected:
        old={d['id']:d for d in recovery.baseline(p,base)}
        before=old.get(unit['id']);after=None if unit.get('operation')=='disable' else row['document']
        if documents.get(unit['id']) not in (before,after):raise ValueError('所选策略与当前已应用版本冲突，请核对配置')
        if after:documents[unit['id']]=after
        else:documents.pop(unit['id'],None)
    documents=dsl.canonical_documents(list(documents.values()))
    targets=dsl.target_snapshot(scope,documents)
    for p,_,_,_ in selected:
        prior={t['id']:t for t in p['targets']}
        if set(prior)!={t['id'] for t in targets}:raise ValueError('受影响 Agent 集合已变化，需重新批准')
        stable=('id','agent_type','resources','launch_hash','base_hash','system_revision','console_retained')
        if scope!='system':stable+=('system_dsl_revision',)
        if any(any(t.get(k)!=prior[t['id']].get(k) for k in stable) for t in targets):raise ValueError('目标、权限或继承配置已变化，不能沿用原批准')
    from ..history.agent_context import validate_documents
    validate_documents(scope,documents,base['documents'])
    return {'scope_id':scope,'base_hash':base['document_hash'],'base_revision':base['revision'],
            'documents':documents,'targets':targets,'materials':materials,
            'items':[{'id':p['id'],'candidate_hash':p['proposal_hash'],'approval_hash':receipt['approval_hash'],
                      'configuration_id':unit['id'],'revision':unit['revision'],'operation':unit.get('operation','apply')} for p,unit,_,receipt in selected]}

def public(plan):
    proof=plan['proof']
    labels={'append':'追加限制，不重启 Agent','replace':'同一执行域替换完整策略，不重启 Agent',
            'merged':'合并完整策略，重建一次执行域'}
    return {'id':plan['id'],'plan_hash':plan['plan_hash'],'state':plan['state'],'mode':plan['mode'],
            'scope_id':proof['scope_id'],'record_count':len(plan['items']),
            'document_count':len(proof['documents']),'target_count':len(proof['targets']),
            'mode_label':labels[plan['mode']],
            'items':proof['items'],'documents':proof['documents'],'result':plan['result']}


def _backfill_applied(items):
    from . import approval_decisions as decisions
    from .approval_views import raw_detail
    out=[]
    for item in items:
        value=decisions._backfill(raw_detail(item['id']),'applied',item['approval_hash'])
        if value:out.append(value)
    return out

@lifecycle
def prepare(items,request_key,mode='auto'):
    request_hash=digest({'items':items,'mode':mode})
    with db.connect() as con:old=con.execute('SELECT id,request_hash FROM policy_application_sets WHERE request_key=?',(request_key,)).fetchone()
    if old:
        if old['request_hash']!=request_hash:raise ValueError('请求键已用于其他加载选择')
        return public(load(old['id']))
    proof=_proof(items)
    ident=uuid.uuid4().hex
    p=dsl.propose(proof['scope_id'],{'documents':proof['documents'],'base_hash':proof['base_hash'],
                                  'base_revision':proof['base_revision'],'request_key':'application:'+ident})
    if p['state']!='pending':raise ValueError(p['result'].get('error') or '组合策略未通过实际后端编译')
    chosen='merged'
    if mode not in ('auto','append','replace','merged'):raise ValueError('加载方式不合法')
    if mode!='merged' and proof['scope_id']!='system' and len(proof['targets'])==1:
        target=proof['targets'][0];row=store.get(target['id'])
        from ..broker_client import call
        request={'instance_id':row['id'],'generation':row['generation'],'policy_hash':row['policy_hash'],
                 'base_dsl_hash':target['current_dsl_hash'],
                 'dsl_documents':dsl.documents_for(row['id'],proof['scope_id'],proof['documents'])}
        snapshot_engine=bool((row.get('runtime') or {}).get('snapshot_engine'))
        if mode in ('auto','replace') and (snapshot_engine or mode=='replace'):
            availability=call({'action':'agent-instance-dsl-replace-plan',**request},timeout=60)
            if availability.get('replace'):chosen='replace'
            elif mode=='replace':raise ValueError(availability.get('reason') or '当前执行域不能热替换完整策略')
        if chosen=='merged' and mode in ('auto','append'):
            availability=call({'action':'agent-instance-dsl-update-plan',**request},timeout=30)
            if availability.get('append'):chosen='append'
            elif mode=='append':raise ValueError(availability.get('reason') or '当前变化不能安全追加，请选择合并加载')
    elif mode in ('append','replace'):raise ValueError('同域更新要求一个正在运行的 Agent 执行域')
    # Compilation and mode discovery must not change any reviewed identity.
    if _proof(items)!=proof:raise ValueError('生成加载计划期间资料或执行环境已变化，请刷新')
    plan_hash=digest({'proof':proof,'proposal_hash':p['proposal_hash'],'mode':chosen})
    with db.connect() as con:
        con.execute('INSERT INTO policy_application_sets VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                    (ident,request_key,request_hash,p['id'],json.dumps(items),json.dumps(proof),plan_hash,chosen,'prepared',None,db.now()))
    return public(load(ident))

@lifecycle
def apply(ident,plan_hash):
    from . import controller as controller,approval_decisions as decisions
    plan=load(ident)
    if plan['plan_hash']!=plan_hash:raise ValueError('加载计划指纹不一致')
    if plan['state']=='applied':
        result={**plan['result'],'idempotent':True};backfills=_backfill_applied(plan['proof']['items'])
        return {**result,'runtime_backfills':backfills} if backfills else result
    if plan['state']!='prepared':raise ValueError('此加载计划已处理或结果待核验，不能重复加载')
    if _proof(plan['items'])!=plan['proof']:raise ValueError('核对后的资料、配置或执行目标已变化，请重新预览')
    proof=plan['proof'];targets=proof['targets'];scope=proof['scope_id']
    with db.connect() as con:
        con.execute("UPDATE policy_application_sets SET state='applying' WHERE id=?",(ident,))
        for item in proof['items']:
            changed=con.execute("UPDATE policy_approval_decisions SET state='applying' WHERE approval_id=? AND approval_hash=? AND state='approved'",(item['id'],item['approval_hash'])).rowcount
            if changed!=1:raise ValueError('批准回执已被其他操作处理')
    try:
        if plan['mode']=='merged':result=dsl.apply(scope,plan['proposal_id'],_proposal(plan['proposal_id'])['proposal_hash'])
        else:
            controller.close_runtime_gates([store.get(t['id']) for t in targets])
            with db.connect() as con:con.execute("UPDATE instance_dsl_scopes SET phase='updating' WHERE scope_id=?",(scope,))
            row=store.get(scope)
            from ..broker_client import call
            action='agent-instance-dsl-replace' if plan['mode']=='replace' else 'agent-instance-dsl-append'
            runtime=call({'action':action,'instance_id':scope,'generation':row['generation'],
                          'policy_hash':row['policy_hash'],'base_dsl_hash':targets[0]['current_dsl_hash'],
                          'dsl_documents':dsl.documents_for(scope,scope,proof['documents']),
                          'application_id':ident,'approval_refs':[r['approval_hash'] for r in proof['items']]},timeout=90)
            if (runtime.get('generation')!=row['generation'] or runtime.get('dsl_hash')!=targets[0]['next_dsl_hash']
                or runtime.get('pid')!=targets[0]['pid'] or runtime.get('domain_id')!=targets[0]['domain_id']
                or not runtime.get('policy_artifact',{}).get('loaded')):
                raise RuntimeError('同域策略更新后的运行回执不匹配，执行保持暂停')
            if plan['mode']=='replace' and (not runtime.get('snapshot_id') or not runtime.get('policy_epoch')):
                raise RuntimeError('同域替换缺少 ActPlane 快照版本回执，执行保持暂停')
            dsl.record_receipt(scope,row['generation'],runtime)
            store.update(scope,runtime=runtime)
            with db.connect() as con:
                con.execute("INSERT INTO instance_dsl_scopes VALUES(?,?,?,?,?,?) ON CONFLICT(scope_id) DO UPDATE SET documents_json=excluded.documents_json,document_hash=excluded.document_hash,revision=excluded.revision,phase='ready',updated_at=excluded.updated_at",
                            (scope,proof['base_revision']+1,json.dumps(proof['documents']),digest(proof['documents']),'ready',db.now()))
            result={'id':ident,'state':'applied','affected_count':1,'resumed_count':0,
                    'targets':[{'id':scope,'status':'active','generation':row['generation'],
                                **({key:runtime[key] for key in ('snapshot_id','policy_epoch')} if plan['mode']=='replace' else {})}],
                    'mode':plan['mode']}
            controller.open_runtime_gate(store.get(scope));controller.observer.collect()
        result={**result,'id':ident,'mode':plan['mode'],'record_ids':[r['id'] for r in proof['items']]}
        loaded=[]
        for target in targets:
            current=store.get(target['id']);saved=dsl.receipt(target['id'],current['generation'])
            if saved:loaded.append({'instance_id':target['id'],**saved['artifact']})
        with db.connect() as con:
            internal=_proposal(plan['proposal_id'])
            con.execute("UPDATE instance_dsl_proposals SET state='applied',result_json=? WHERE id=?",(json.dumps({**internal['result'],'application':result,**({'loaded_compilations':loaded} if loaded else {})}),plan['proposal_id']))
            for item in proof['items']:
                p=_proposal(item['id'])
                con.execute("UPDATE instance_dsl_proposals SET state='applied',result_json=? WHERE id=?",(json.dumps({**p['result'],'application':result}),item['id']))
                con.execute("UPDATE policy_approval_decisions SET state='applied' WHERE approval_id=? AND approval_hash=?",(item['id'],item['approval_hash']))
            con.execute("UPDATE policy_application_sets SET state='applied',result_json=? WHERE id=?",(json.dumps(result),ident))
            db.audit(con,None,'policy_set_applied','authenticated_operator',{'application_id':ident,'mode':plan['mode'],'approval_ids':result['record_ids']})
        backfills=_backfill_applied(proof['items'])
        return {**result,'runtime_backfills':backfills} if backfills else result
    except Exception:
        pause_state='failed'
        for target in targets:
            try:decisions.fail_closed({'kind':'dsl','scope_id':scope,'targets':[target]})
            except Exception:pause_state='pause_unverified'
        with db.connect() as con:
            con.execute("UPDATE policy_application_sets SET state='failed' WHERE id=?",(ident,))
            con.execute("UPDATE instance_dsl_scopes SET phase='blocked' WHERE scope_id=?",(scope,))
            for item in proof['items']:con.execute('UPDATE policy_approval_decisions SET state=? WHERE approval_id=?',(pause_state,item['id']))
        raise

def _proposal(ident):
    with db.connect() as con:row=con.execute('SELECT * FROM instance_dsl_proposals WHERE id=?',(ident,)).fetchone()
    if not row:raise ValueError('加载提案不存在')
    return dsl.unpack(row)
