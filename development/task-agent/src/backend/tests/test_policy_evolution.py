import uuid

import pytest

from agentscope_app import db
from agentscope_app.instances import policy_evolution as evolution
from agentscope_app.instances import policy_feedback


TABLES=('global_policy_feedback_hooks','global_policy_activation_receipts','global_policy_rollouts','global_policy_events',
        'global_policy_candidates','global_policy_traces','global_policy_write_keys',
        'global_runtime_policy_versions','global_policy_baseline_versions','global_policy_state')

@pytest.fixture
def global_policy(client,monkeypatch):
    with db.connect() as con:
        for table in TABLES:con.execute('DELETE FROM '+table)
        evolution.init(con)
    targets=[]
    for index in (1,2):
        targets.append({'id':f'instance-{index:016x}','name':f'controlled-{index}','mode':'controlled',
            'gate':'open','generation':f'{index:032x}','runtime':{'domain_id':100+index,'pid':200+index,
            'start_ticks':str(300+index),'host_id':'host','boot_id':'boot','snapshot_engine':True},
            'launch':{'argv':['/usr/bin/agent']}})
    monkeypatch.setattr(evolution,'_active_targets',lambda:[{**row['runtime'],'id':row['id'],'name':row['name'],
        'generation':row['generation'],'executable':'/usr/bin/agent'} for row in targets])
    from agentscope_app.instances import controller,store
    monkeypatch.setattr(store,'get',lambda ident:next(row for row in targets if row['id']==ident))
    gates=[]
    monkeypatch.setattr(controller,'close_runtime_gates',lambda rows:gates.append(('close',[r['id'] for r in rows])))
    monkeypatch.setattr(controller,'open_runtime_gate',lambda row:gates.append(('open',row['id'])))
    monkeypatch.setattr(controller.observer,'collect',lambda:None)
    active={row['id']:{'snapshot_id':1,'epoch':1,'policy_digest':10,'n_rules':1,'n_updates':0} for row in targets}
    staged={};frozen=set();calls=[]
    def broker(message,timeout=30):
        calls.append(message);ident=message['instance_id'];op=message['action'].removeprefix('agent-instance-policy-snapshot-')
        expectation={'snapshot_id':active[ident]['snapshot_id'],'epoch':active[ident]['epoch'],
            'append_rule_head':0,'append_update_head':0}
        if op=='query':return {'kernel':{'active':active[ident],'expectation':expectation}}
        if op=='freeze':frozen.add(ident);return {'generation':message['generation'],'domain_id':message['domain_id'],'frozen':True}
        if op=='thaw':frozen.discard(ident);return {'generation':message['generation'],'domain_id':message['domain_id'],'frozen':False}
        if op=='stage':
            assert message['expected']==expectation
            staged[ident]={'snapshot_id':message['snapshot_id'],'epoch':0,'policy_digest':20,'n_rules':2,'n_updates':0}
            return {'kernel':staged[ident]}
        if op=='commit':
            value={**staged[ident],'epoch':expectation['epoch']+1};active[ident]=value;return {'kernel':value}
        if op=='abort':staged.pop(ident,None);return {'kernel':{}}
        raise AssertionError(op)
    monkeypatch.setattr(evolution,'broker_call',broker)
    return {'targets':targets,'gates':gates,'active':active,'staged':staged,'frozen':frozen,'calls':calls,'broker':broker}

def request(state,operations,key=None):
    return {'expected_version':state['state_revision'],'base_runtime_version':state['current_runtime_version_id'],
        'operations':operations,'request_key':key or uuid.uuid4().hex,
        'source':{'program_name':'Codex','executable_path':'C:/tools/codex.exe','control_status':'审计来源，不参与策略选择'}}

def rule(title='禁止危险执行',name='deny-danger'):
    return {'title':title,'dsl':f'rule {name}:\n  notify exec "danger"\n  because "global policy"'}

def activate(candidate):
    return evolution.activate_candidate(candidate['id'],{'expected_version':candidate['expected_version'],
        'candidate_digest':candidate['candidate_digest'],'request_key':uuid.uuid4().hex})

def test_snapshot_dsl_marks_every_compiled_rule_with_agentscope_source():
    uid='r-0123456789abcdef'
    dsl=evolution._snapshot_dsl([{'rule_uid':uid,'title':'two rules','layer':'runtime','dsl':
        'rule one:\n  notify exec "one"\n  because "one"\n\n'
        'rule two:\n  notify exec "two"\n  because "two"'}])
    assert dsl.count(f'# actplane-rule-source ref=agentscope:{uid} mode=locked')==2

def test_add_edit_delete_switch_two_domains_without_changing_execution_identity(global_policy):
    state=evolution.status();added=evolution.create_candidate(request(state,[{'op':'add','rule':rule()}]));result=activate(added)
    assert result['state']=='succeeded' and result['verified_count']==2
    runtime=evolution.status()['current_runtime'];stored=runtime['rules'][0]
    before=[(t['runtime']['pid'],t['generation']) for t in global_policy['targets']]
    edited=evolution.create_candidate(request(evolution.status(),[{'op':'edit','rule_uid':stored['rule_uid'],
        'expected_rule_hash':stored['rule_hash'],'rule':rule('修改后的规则','deny-danger-v2')}]))
    activate(edited);changed=evolution.status()['current_runtime']['rules'][0]
    deleted=evolution.create_candidate(request(evolution.status(),[{'op':'delete','rule_uid':changed['rule_uid'],
        'expected_rule_hash':changed['rule_hash']}]))
    activate(deleted)
    assert evolution.status()['current_runtime']['rules']==[]
    assert before==[(t['runtime']['pid'],t['generation']) for t in global_policy['targets']]
    assert [call['action'] for call in global_policy['calls']].count('agent-instance-policy-snapshot-commit')==6
    first_commit=next(index for index,call in enumerate(global_policy['calls']) if call['action'].endswith('-commit'))
    assert sum(call['action'].endswith('-freeze') for call in global_policy['calls'][:first_commit])==2
    assert global_policy['frozen']==set()

def test_candidate_requires_real_compilation_and_v1_snapshot_support(global_policy):
    with pytest.raises(ValueError):
        evolution.create_candidate(request(evolution.status(),[{'op':'add','rule':{
            'title':'语法错误','dsl':'rule broken:\n  this is not ActPlane DSL'}}]))
    with pytest.raises(ValueError,match='unlink/rename'):
        evolution.create_candidate(request(evolution.status(),[{'op':'add','rule':{
            'title':'删除文件','dsl':'rule deny-unlink:\n  block unlink file "/tmp/x"\n  because "V1 rejects unlink"'}}]))
    assert evolution.evolution()['traces']==[]

def test_stage_failure_commits_nothing_and_reopens_old_policy(global_policy,monkeypatch):
    real=global_policy['broker'];commits=[]
    def fail_second(message,timeout=30):
        if message['action'].endswith('-stage') and message['instance_id'].endswith('2'):raise RuntimeError('capacity exhausted')
        if message['action'].endswith('-commit'):commits.append(message)
        return real(message,timeout)
    monkeypatch.setattr(evolution,'broker_call',fail_second)
    candidate=evolution.create_candidate(request(evolution.status(),[{'op':'add','rule':rule()}]))
    with pytest.raises(RuntimeError,match='capacity exhausted'):activate(candidate)
    assert commits==[] and evolution.status()['phase']=='ready'
    assert sum(item[0]=='open' for item in global_policy['gates'])==2

def test_lease_drain_failure_commits_nothing_and_reopens_old_policy(global_policy,monkeypatch):
    monkeypatch.setattr(evolution,'_drain',lambda targets:(_ for _ in ()).throw(RuntimeError('lease still active')))
    candidate=evolution.create_candidate(request(evolution.status(),[{'op':'add','rule':rule()}]))
    with pytest.raises(RuntimeError,match='lease still active'):activate(candidate)
    assert evolution.status()['phase']=='ready'
    assert not any(call['action'].endswith('-stage') or call['action'].endswith('-commit') for call in global_policy['calls'])
    assert sum(item[0]=='open' for item in global_policy['gates'])==2

def test_active_targets_include_paused_but_not_stopped_domains(monkeypatch):
    from agentscope_app.instances import store
    rows=[]
    for gate in ('open','paused','closed'):
        rows.append({'id':f'instance-{gate}','name':gate,'mode':'controlled','gate':gate,
            'generation':'a'*32,'runtime':{'domain_id':7,'pid':8},'launch':{'argv':['/usr/bin/agent']}})
    rows.append({'id':'observed','name':'observed','mode':'observed','gate':'open',
        'generation':'b'*32,'runtime':{'domain_id':9,'pid':10},'launch':{'argv':['/usr/bin/other']}})
    monkeypatch.setattr(store,'rows',lambda:rows)
    assert [row['id'] for row in evolution._active_targets()]==['instance-open','instance-paused']

def test_partial_commit_failure_keeps_global_pause_and_old_pointer(global_policy,monkeypatch):
    real=global_policy['broker'];before=evolution.status()['current_runtime']['id']
    def fail_second(message,timeout=30):
        if message['action'].endswith('-commit') and message['instance_id'].endswith('2'):raise RuntimeError('lost connection')
        return real(message,timeout)
    monkeypatch.setattr(evolution,'broker_call',fail_second)
    candidate=evolution.create_candidate(request(evolution.status(),[{'op':'add','rule':rule()}]))
    with pytest.raises(RuntimeError,match='lost connection'):activate(candidate)
    after=evolution.status()
    assert after['phase']=='blocked' and after['current_runtime']['id']==before
    assert not any(item[0]=='open' for item in global_policy['gates'])
    assert global_policy['frozen']=={row['id'] for row in global_policy['targets']}
    rollout=evolution.rollout_detail(after['pending_rollout_id'])
    assert rollout['state']=='convergence_required'

def test_same_activation_key_resumes_forward_convergence(global_policy,monkeypatch):
    real=global_policy['broker'];failed={'value':False}
    def fail_once(message,timeout=30):
        if message['action'].endswith('-commit') and message['instance_id'].endswith('2') and not failed['value']:
            failed['value']=True
            raise RuntimeError('temporary disconnect')
        return real(message,timeout)
    monkeypatch.setattr(evolution,'broker_call',fail_once)
    candidate=evolution.create_candidate(request(evolution.status(),[{'op':'add','rule':rule()}]))
    activation={'expected_version':candidate['expected_version'],'candidate_digest':candidate['candidate_digest'],
        'request_key':uuid.uuid4().hex}
    with pytest.raises(RuntimeError,match='temporary disconnect'):
        evolution.activate_candidate(candidate['id'],activation)
    with pytest.raises(ValueError,match='尚未完全收敛'):
        evolution.launch_snapshot()
    resumed=evolution.activate_candidate(candidate['id'],activation)
    state=evolution.status()
    assert resumed['state']=='succeeded' and resumed['verified_count']==2
    assert state['phase']=='ready' and state['current_runtime']['id']==resumed['target_runtime_version_id']
    assert [event['kind'] for event in evolution.evolution(candidate['trace_id'])['events']][-2:]==[
        'forward_convergence','forward_convergence']

def test_promoted_baseline_is_immutable_to_runtime_edit_and_original_is_one_time(global_policy):
    candidate=evolution.create_candidate(request(evolution.status(),[{'op':'add','rule':rule()}]));activate(candidate)
    baseline=evolution.baseline_from_trace(candidate['trace_id'],{'expected_version':evolution.status()['state_revision'],
        'request_key':uuid.uuid4().hex,'actor':'tester'})
    evolution.activate_baseline(baseline['id'],{'expected_version':evolution.status()['state_revision'],
        'request_key':uuid.uuid4().hex,'actor':'tester'})
    current=evolution.status();protected=current['current_baseline']['rules'][0]
    with pytest.raises(ValueError,match='安全基线规则'):
        evolution.create_candidate(request(current,[{'op':'delete','rule_uid':protected['rule_uid'],
            'expected_rule_hash':protected['rule_hash']}]))
    marked=evolution.mark_original(baseline['id'],{'expected_version':current['state_revision'],
        'request_key':uuid.uuid4().hex,'actor':'tester'})
    assert marked['original_version_id']==baseline['id']
    with pytest.raises(ValueError,match='已经登记'):
        evolution.mark_original(baseline['id'],{'expected_version':marked['state_revision'],
            'request_key':uuid.uuid4().hex,'actor':'tester'})


def test_kernel_block_hook_creates_exact_file_edit_and_pending_global_feedback(global_policy,monkeypatch):
    write_rule={'title':'阻止受保护目录写入','dsl':'rule deny-protected-write:\n  block write file "/w/0/protected/**" if true\n  because "protected"'}
    added=evolution.create_candidate(request(evolution.status(),[{'op':'add','rule':write_rule}]))
    activate(added)
    runtime=evolution.status()['current_runtime'];source=runtime['rules'][0]
    target=global_policy['targets'][0];generation=target['generation'];instance_id=target['id'];domain=target['runtime']['domain_id']
    with db.connect() as con:
        receipt=con.execute('''SELECT rollout_id,expected_json FROM global_policy_activation_receipts
            WHERE instance_id=? AND generation=? ORDER BY updated_at DESC LIMIT 1''',(instance_id,generation)).fetchone()
        expected=__import__('json').loads(receipt['expected_json'])
        expected['rule_symbols']=[{'rule_uid':501,'source_rule_uid':source['rule_uid'],'rule_name':'deny-protected-write','clause_source_index':0}]
        con.execute('UPDATE global_policy_activation_receipts SET expected_json=? WHERE rollout_id=? AND instance_id=?',
                    (__import__('json').dumps(expected),receipt['rollout_id'],instance_id))
        con.execute('INSERT INTO instance_events(instance_id,generation,kind,session_id,call_id,tool,detail_json,created_at) VALUES(?,?,?,?,?,?,?,?)',
                    (instance_id,generation,'tool_start','native-session','call-1','write',
                     __import__('json').dumps({'kernel_call_tag':'9001','domain_id':domain}),db.now()))
        event={'event':'taint_violation','event_id':'kernel-1','policy_snapshot_id':runtime['snapshot_id'],
            'policy_epoch':2,'policy_digest':'abcd','rule_uid':501,'op':'write',
            'target':'/w/0/protected/report.md','blocked':True,'killed':False,
            'process_domain_id':domain,'tool_call_tag':'9001','rule':{'name':'deny-protected-write','reason':'protected'}}
        saved=con.execute('INSERT INTO instance_kernel_events(instance_id,generation,source_key,bundle_hash,domain_id,event_json,created_at) VALUES(?,?,?,?,?,?,?)',
            (instance_id,generation,'hook:1',None,domain,__import__('json').dumps(event),db.now()))
        kernel_event_id=saved.lastrowid
    offers=[];admitted=set()
    def feedback_broker(message,timeout=3):
        if message['action'].endswith('-offer'):
            offers.append(message['offer']);return {'state':'pending'}
        if message['action'].endswith('-deliver'):
            admitted.add(message['feedback_id']);return {'state':'admitted','persisted':True}
        return {'offers':[{'id':item['id'],'state':'admitted' if item['id'] in admitted else 'pending'} for item in offers]}
    monkeypatch.setattr(policy_feedback,'broker',feedback_broker)
    result=policy_feedback.capture(target,[kernel_event_id])
    hook=policy_feedback.detail(result['hook_ids'][0]);candidate=evolution._candidate(hook['candidate_id'])
    assert hook['state']=='candidate_pending' and hook['session_id']=='native-session' and hook['call_id']=='call-1'
    assert candidate['operations'][0]['op']=='edit'
    assert 'unless target "/w/0/protected/report.md"' in candidate['operations'][0]['rule']['dsl']
    assert offers[0]['event']['candidate_pending'] is True and offers[0]['event']['global_scope'] is True
    assert policy_feedback.binding(kernel_event_id,instance_id,generation)['feedback_delivered'] is False
    with db.connect() as con:
        con.execute('INSERT INTO instance_events(instance_id,generation,kind,session_id,call_id,tool,detail_json,created_at) VALUES(?,?,?,?,?,?,?,?)',
                    (instance_id,generation,'tool_result','native-session','call-1','write',
                     __import__('json').dumps({'succeeded':False}),db.now()))
    policy_feedback.reconcile(target)
    assert policy_feedback.binding(kernel_event_id,instance_id,generation)['feedback_delivered'] is True

    # A shared-executor event without one trusted tool tag is audited but is
    # never injected into an arbitrary session and never creates a candidate.
    event['event_id']='kernel-2';event['tool_call_tag']='';event['target']='/w/0/protected/other.md'
    with db.connect() as con:
        saved=con.execute('INSERT INTO instance_kernel_events(instance_id,generation,source_key,bundle_hash,domain_id,event_json,created_at) VALUES(?,?,?,?,?,?,?)',
            (instance_id,generation,'hook:2',None,domain,__import__('json').dumps(event),db.now()))
        unattributed_id=saved.lastrowid
    second=policy_feedback.capture(target,[unattributed_id]);unattributed=policy_feedback.detail(second['hook_ids'][0])
    assert unattributed['state']=='unattributed' and unattributed['candidate_id'] is None
    assert len(offers)==1
