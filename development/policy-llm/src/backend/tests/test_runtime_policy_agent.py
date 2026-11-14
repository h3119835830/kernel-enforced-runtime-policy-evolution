"""Runtime Agent tests use real DSL documents and mocked privileged loading.

They verify orchestration contracts, not a live BPF-LSM deployment.
"""
import copy
import json
import re
import time
import uuid

import pytest

from agentscope_app import db
from agentscope_app.instances import dsl_policy as dsl, runtime_policy_agent as runtime, store
from agentscope_app.instances.policy import digest
from test_dsl_configuration import world


@pytest.fixture(autouse=True)
def clear_runtime_hooks():
    with db.connect() as con:
        runtime.init(con)
        con.execute('DELETE FROM agent_runtime_policy_hooks')
    yield
    with db.connect() as con:
        con.execute('DELETE FROM agent_runtime_policy_hooks')


def policy_document():
    return {'id':'private-files','name':'阻止读取私有目录','managed_identity':True,'metadata':{},
            'original_dsl':'rule private_files:\n  block read file "/w/0/private/**" if AGENT\n  because "只允许读取公开资料"'}


def seed(world,document=None):
    document=document or policy_document();row=store.get(world.a['id']);generation=uuid.uuid4().hex
    store.update(row['id'],generation=generation,gate='open',runtime={'verified':True,'domain_id':900,'pid':1234})
    with db.connect() as con:
        con.execute('INSERT OR REPLACE INTO instance_dsl_scopes VALUES(?,?,?,?,?,?)',
                    (row['id'],1,json.dumps([document]),digest([document]),'ready',db.now()))
    return store.get(row['id']),document


def hook(row,document,direction='expand',grant='target',target='/w/0/private/file.txt'):
    context={'target':target,'operation':'read','clause_source_index':0,'because':'只允许读取公开资料','document_rule_count':1}
    return {'id':'pf-'+'1'*32,'instance_id':row['id'],'generation':row['generation'],'domain_id':900,
            'direction':direction,'operation':'read','target':target,'because_text':context['because'],
            'grant_scope':grant,'document_id':document['id'],'document_hash':digest(document),'context':context}


def inspect(runner):
    runner.execute({'tool':'inspect_runtime_policy_request','arguments':{}})


def test_expansion_agent_can_only_add_exact_exception_and_preserves_source(world):
    row,document=seed(world);runner=runtime.RuntimePolicyAgent(None,hook(row,document))
    inspect(runner)
    value=runner.execute({'tool':'draft_exact_file_exception','arguments':{}})['result']
    result=runner.resolve_submission({'candidate_id':value['candidate_id'],'summary':'仅对用户确认的精确文件增加一次读取例外。'})
    changed=result['documents'][0]['original_dsl']
    assert result['operation']=='edit' and 'unless target "/w/0/private/file.txt"' in changed
    assert runtime._source_lines(changed)==runtime._source_lines(document['original_dsl'])==[]
    assert changed.replace(' unless target "/w/0/private/file.txt"','')==document['original_dsl']


def test_rule_delete_requires_rule_scoped_native_authorization(world):
    row,document=seed(world);runner=runtime.RuntimePolicyAgent(None,hook(row,document))
    inspect(runner)
    with pytest.raises(ValueError,match='精确目标'):
        runner.execute({'tool':'draft_delete_blocking_rule','arguments':{}})
    allowed=runtime.RuntimePolicyAgent(None,hook(row,document,grant='rule'));inspect(allowed)
    value=allowed.execute({'tool':'draft_delete_blocking_rule','arguments':{}})['result']
    result=allowed.resolve_submission({'candidate_id':value['candidate_id'],'summary':'用户明确允许删除完整命中规则并理解影响范围。'})
    assert result['operation']=='delete' and result['documents']==[]


def test_rule_delete_preserves_source_declarations_in_the_same_document(world):
    document=policy_document();document['original_dsl']='source SECRET = file "/w/0/secret/**"\n'+document['original_dsl']
    row,document=seed(world,document);runner=runtime.RuntimePolicyAgent(None,hook(row,document,grant='rule'))
    value=runner.execute({'tool':'draft_delete_blocking_rule','arguments':{}})['result']
    result=runner.resolve_submission({'candidate_id':value['candidate_id'],'summary':'删除唯一命中规则但保留原始 SOURCE 声明。'})
    assert result['operation']=='delete' and len(result['documents'])==1
    assert result['documents'][0]['original_dsl']=='source SECRET = file "/w/0/secret/**"'


@pytest.mark.parametrize('grant,rule_count,expected',[
    ('target',1,'draft_exact_file_exception'),
    ('rule',1,'draft_delete_blocking_rule'),
    ('rule',2,'draft_exact_file_exception')])
def test_native_agent_exposes_only_the_server_authorized_patch_primitive(world,grant,rule_count,expected):
    row,document=seed(world);request=hook(row,document,grant=grant);request['context']['document_rule_count']=rule_count
    runner=runtime.RuntimePolicyAgent(None,request)
    tools=runner.native_tool_definitions(lambda properties,required:{'type':'object','properties':properties,'required':required},
                                         {'type':'string'})
    assert [tool['name'] for tool in tools]==[expected,'submit_runtime_policy_patch']


def test_rq4_tightening_adds_one_exact_env_block_and_never_rewrites_existing_rule(world):
    row,document=seed(world);request=hook(row,document,'tighten',None,'/w/0/project/.env')
    runner=runtime.RuntimePolicyAgent(None,request);inspect(runner)
    value=runner.execute({'tool':'draft_add_exact_env_block','arguments':{}})['result']
    result=runner.resolve_submission({'candidate_id':value['candidate_id'],'summary':'追加新发现 .env 的精确读取阻断，不修改已有策略。'})
    assert result['operation']=='add' and result['documents'][0]==document
    added=result['documents'][1]
    assert added['managed_identity'] is True and 'block read file "/w/0/project/.env" if AGENT' in added['original_dsl']
    assert runtime._source_lines(added['original_dsl'])==[]


@pytest.mark.parametrize('direction,grant,target,expected_operation,expected_text',[
    ('expand','target','/w/0/private/file.txt','edit','unless target "/w/0/private/file.txt"'),
    ('expand','rule','/w/0/private/file.txt','delete',None),
    ('tighten',None,'/w/0/project/.env','add','block read file "/w/0/project/.env" if AGENT'),
])
def test_default_generation_materializes_authorized_patch_without_agent_loop(
        world,direction,grant,target,expected_operation,expected_text):
    row,document=seed(world)
    started=time.monotonic()
    result,metadata=runtime.generate(hook(row,document,direction,grant,target))
    elapsed=time.monotonic()-started
    joined='\n'.join(item['original_dsl'] for item in result['documents'])
    assert result['operation']==expected_operation and result['authority']=='candidate_only'
    assert (expected_text in joined) if expected_text else ('rule private_files:' not in joined)
    assert metadata['provider']=='server-runtime-materializer' and metadata['model']=='none'
    assert metadata['budget_ms']==10000 and metadata['retry_count']==0
    assert elapsed < 1


def test_legacy_runtime_pi_diagnostic_path_disables_hidden_retries():
    from agentscope_app.instances.pi_provider import _agent_settings
    runtime_settings=_agent_settings(True)
    assert runtime_settings['retry']=={'enabled':False,'maxRetries':0,
        'provider':{'timeoutMs':8000,'maxRetries':0,'maxRetryDelayMs':0}}
    assert runtime_settings['httpIdleTimeoutMs']==8000
    assert 'retry' not in _agent_settings(False)


def test_native_permission_answer_must_match_one_exact_runtime_request():
    ident='pf-'+'a'*32;question_id='agentscope_expand_'+ident+'_target'
    text=json.dumps({'source':'native_user_question','questions':[{'id':question_id,'question':'允许读取精确文件？'}],
                     'answers':[{'id':question_id,'selected':[],'custom':'允许'}]},ensure_ascii=False)
    assert runtime._decision(text,ident)['grant_scope']=='target'
    assert runtime._decision(text,ident.replace('a','b')) is None
    ambiguous=json.dumps({'source':'native_user_question','questions':[{'id':question_id}],
                          'answers':[{'id':question_id,'selected':['允许本次最小扩权'],'custom':'允许'}]},ensure_ascii=False)
    assert runtime._decision(ambiguous,ident) is None


@pytest.mark.parametrize('direction,event,expected_state',[
    ('expand',{'event':'taint_violation','blocked':True,'killed':False,'effect':'block','op':'read','target':'/w/0/private/file.txt'},'awaiting_user'),
    ('tighten',{'event':'taint_violation','blocked':False,'killed':False,'effect':'notify','op':'read','target':'/w/0/project/.env'},'authorized')])
def test_kernel_capture_routes_agent_block_to_expansion_and_env_notify_to_rq4(world,monkeypatch,direction,event,expected_state):
    document=policy_document()
    if direction=='tighten':
        document={**document,'original_dsl':'rule watch_env:\n  notify read file "**/.env" if AGENT\n  because "用户不允许读取敏感 .env"'}
    row,document=seed(world,document)
    saved={'generation':row['generation'],'bundle_hash':'bundle','artifact':{'documents':[]}}
    record={'source_ref':'rules/runtime.dsl','scope_id':row['id'],'document_id':document['id'],
            'original_document':document['original_dsl'],'statement':'用户不允许读取敏感文件',
            'compiled_refs':[{'clause_hash':'h'*64,'clause_source_index':0}]}
    monkeypatch.setattr(dsl,'receipt',lambda *args:saved)
    monkeypatch.setattr(dsl,'policy_records',lambda *args,**kwargs:[record])
    from agentscope_app.instances import sessions
    monkeypatch.setattr(sessions,'project_kernel',lambda *args,**kwargs:{'attribution':'trusted_tool_tag','session_id':'s1','call_id':'c1',
        'source_refs':[{'source_ref':'rules/runtime.dsl','clause_hash':'h'*64}],'reason':'用户不允许读取敏感文件'})
    offered=[];monkeypatch.setattr(runtime,'_offer',lambda row,hook:offered.append(hook['id']))
    with db.connect() as con:
        cursor=con.execute('''INSERT INTO instance_kernel_events(instance_id,generation,source_key,bundle_hash,domain_id,event_json,created_at)
            VALUES(?,?,?,?,?,?,?)''',(row['id'],row['generation'],uuid.uuid4().hex,'bundle',900,json.dumps(event),db.now()))
        event_id=cursor.lastrowid
    result=runtime.capture(row,[event_id]);saved_hook=runtime.detail(result['hook_ids'][0])
    assert saved_hook['direction']==direction and saved_hook['state']==expected_state
    assert bool(offered)==(direction=='expand')
    assert saved_hook['document_id']==document['id'] and saved_hook['context']['authority'].startswith('trusted kernel')


@pytest.mark.parametrize('direction,operation,expected_action',[
    ('tighten','add','agent-instance-dsl-append'),('expand','edit','agent-instance-dsl-replace')])
def test_loaded_mode_is_append_for_rq4_and_snapshot_replace_for_expansion(world,monkeypatch,direction,operation,expected_action):
    row,document=seed(world);request=hook(row,document,direction,'target')
    next_documents=[document,{**runtime._tightening_document({'target':'/w/0/new/.env','because':'敏感文件'}),
                              'id':'new-env'}] if direction=='tighten' else [{**document,'original_dsl':document['original_dsl']+' unless target "/w/0/private/file.txt"'}]
    target={'id':row['id'],'current_dsl_hash':'old-dsl','next_dsl_hash':'next-dsl','pid':1234,'domain_id':900}
    proposal={'id':'proposal','base_hash':dsl.current(row['id'])['document_hash'],'base_revision':1,
              'documents':next_documents,'targets':[target],'result':{'compilations':[]}}
    calls=[]
    def call(message,timeout=90):
        calls.append(message)
        return {'generation':row['generation'],'dsl_hash':'next-dsl','pid':1234,'domain_id':900,
                'snapshot_id':8 if direction=='expand' else None,'policy_epoch':9 if direction=='expand' else None,
                'bundle_hash':'bundle','policy_artifact':{'loaded':True,'documents':[],'compile':{'rules':[]},'effective_dsl':'',
                    **({'snapshot':{'snapshot_id':8,'epoch':9,'domain_id':900,'policy_digest':'a'*16}}
                       if direction=='expand' else {})}}
    monkeypatch.setattr(runtime,'broker',call)
    monkeypatch.setattr(dsl,'documents_for',lambda *args:copy.deepcopy(next_documents))
    monkeypatch.setattr(dsl,'record_receipt',lambda *args:None)
    from agentscope_app.instances import controller
    monkeypatch.setattr(controller,'close_runtime_gates',lambda rows:None)
    monkeypatch.setattr(controller,'open_runtime_gate',lambda value:None)
    application=runtime._apply({**request,'context_hash':'c'*64},proposal,operation)
    assert calls[0]['action']==expected_action and re.fullmatch(r'[0-9a-f]{32}',calls[0]['application_id'])
    assert application['mode']==('append' if direction=='tighten' else 'replace')
    assert application['verification']['query_verified'] is (True if direction=='expand' else None)


def test_expansion_without_query_attestation_keeps_execution_paused(world,monkeypatch):
    row,document=seed(world);request=hook(row,document)
    next_documents=[{**document,'original_dsl':document['original_dsl']+' unless target "/w/0/private/file.txt"'}]
    proposal={'id':'proposal-no-query','base_hash':dsl.current(row['id'])['document_hash'],'base_revision':1,
              'documents':next_documents,'targets':[{'id':row['id'],'current_dsl_hash':'old-dsl',
                  'next_dsl_hash':'next-dsl','pid':1234,'domain_id':900}],'result':{'compilations':[]}}
    monkeypatch.setattr(runtime,'broker',lambda message,timeout=90:{
        'generation':row['generation'],'dsl_hash':'next-dsl','pid':1234,'domain_id':900,
        'snapshot_id':8,'policy_epoch':9,'bundle_hash':'bundle',
        'policy_artifact':{'loaded':True,'bundle_hash':'bundle','documents':[],
            'compile':{'rules':[]},'effective_dsl':''}})
    monkeypatch.setattr(dsl,'documents_for',lambda *args:copy.deepcopy(next_documents))
    from agentscope_app.instances import controller
    gates=[]
    monkeypatch.setattr(controller,'close_runtime_gates',lambda rows:gates.append('closed'))
    monkeypatch.setattr(controller,'open_runtime_gate',lambda value:gates.append('opened'))
    with pytest.raises(RuntimeError,match='query 回读证明'):
        runtime._apply({**request,'context_hash':'c'*64},proposal,'edit')
    assert gates==['closed'] and store.get(row['id'])['gate']=='paused'
    assert dsl.current(row['id'])['phase']=='blocked'


def test_scripted_expansion_chain_runs_in_order_and_resumes_only_after_verified_replace(world,monkeypatch):
    """Exercise the orchestration order with controlled user/kernel/broker boundaries.

    This is a scripted control trace, not a live task Agent or BPF-LSM test.
    """
    from broker.instance_bridge import feedback_message
    from agentscope_app.instances import controller, sessions

    row,document=seed(world)
    saved={'generation':row['generation'],'bundle_hash':'bundle-before','artifact':{'documents':[],
        'binding':{'domain_id':900},'compile':{'rules':[]}}}
    record={'source_ref':'rules/runtime.dsl','scope_id':row['id'],'document_id':document['id'],
            'original_document':document['original_dsl'],'statement':'只允许读取公开资料',
            'compiled_refs':[{'clause_hash':'h'*64,'clause_source_index':0}]}
    monkeypatch.setattr(dsl,'receipt',lambda *args:saved)
    monkeypatch.setattr(dsl,'policy_records',lambda *args,**kwargs:[record])
    monkeypatch.setattr(sessions,'project_kernel',lambda *args,**kwargs:{
        'attribution':'trusted_tool_tag','session_id':'session-chain','call_id':'read-chain',
        'source_refs':[{'source_ref':'rules/runtime.dsl','clause_hash':'h'*64}],
        'reason':'当前内容不可观看；若任务确需继续，只询问精确文件权限。'})

    trace=[];offered={};scheduled=[];gate=[]
    def broker_call(message,timeout=90):
        action=message['action']
        if action=='agent-instance-policy-feedback-offer':
            offered.update(message['offer'])
            trace.append('because_delivered')
            return {'state':'admitted'}
        if action=='agent-instance-policy-feedback-status':
            return {'offers':[{'id':offered['id'],'state':'admitted'}]}
        if action=='agent-instance-dsl-replace':
            assert re.fullmatch(r'[0-9a-f]{32}',message['application_id'])
            rendered='\n'.join(item['original_dsl'] for item in message['dsl_documents'])
            trace.append('activation_end')
            trace.append('query_verified')
            assert 'unless target "/w/0/private/file.txt"' in rendered
            trace.extend(['semantic_probe_target_allowed','semantic_probe_sibling_blocked'])
            return {'generation':row['generation'],'dsl_hash':'dsl-after','pid':1234,'domain_id':900,
                    'snapshot_id':8,'policy_epoch':9,'bundle_hash':'bundle-after',
                    'policy_artifact':{'loaded':True,'bundle_hash':'bundle-after','documents':[],
                        'compile':{'ok':True,'rules':[]},'effective_dsl':'verified replacement',
                        'snapshot':{'snapshot_id':8,'epoch':9,'domain_id':900,'policy_digest':'b'*16}}}
        raise AssertionError('unexpected broker action: '+action)
    monkeypatch.setattr(runtime,'broker',broker_call)

    trace.append('task_tool_attempt')
    event={'event':'taint_violation','blocked':True,'killed':False,'effect':'block','op':'read',
           'target':'/w/0/private/file.txt'}
    with db.connect() as con:
        cursor=con.execute('''INSERT INTO instance_kernel_events(instance_id,generation,source_key,bundle_hash,domain_id,event_json,created_at)
            VALUES(?,?,?,?,?,?,?)''',(row['id'],row['generation'],uuid.uuid4().hex,'bundle-before',900,
                                     json.dumps(event),db.now()))
        event_id=cursor.lastrowid
    trace.append('kernel_feedback')
    captured=runtime.capture(row,[event_id])
    ident=captured['hook_ids'][0]
    hook_state=runtime.detail(ident)
    assert hook_state['state']=='awaiting_user' and hook_state['offer_state']=='admitted'
    message=feedback_message([offered])
    assert '当前内容不可观看' in message and 'ask_user_question' in message and ident in message

    question_id='agentscope_expand_'+ident+'_target'
    trace.append('native_question')
    answer=json.dumps({'source':'native_user_question',
        'questions':[{'id':question_id,'question':'是否只允许读取 /w/0/private/file.txt？'}],
        'answers':[{'id':question_id,'selected':[],'custom':'允许'}]},ensure_ascii=False)
    trace.append('user_answer')
    store.event(row['id'],'bridge_observation',{
        'bridge_type':'user.question.answered','bridge_payload':{'text':answer}},
        row['generation'],'session-chain','question-chain','ask_user_question')
    monkeypatch.setattr(runtime,'schedule',lambda request_id:scheduled.append(request_id))
    runtime.reconcile(row)
    assert scheduled==[ident] and runtime.detail(ident)['state']=='authorized'

    class ScriptedPolicyProvider:
        def run_agent(self,runner,instructions,payload):
            trace.append('runtime_agent_start')
            assert payload['runtime_request']['id']==ident
            draft=runner.execute({'tool':'draft_exact_file_exception','arguments':{}})['result']
            trace.append('patch_generated')
            result=runner.resolve_submission({'candidate_id':draft['candidate_id'],
                'summary':'仅为原生用户确认的精确文件增加读取例外。'})
            return result,{'provider':'scripted-policy-provider','model':'none'}

    def target_snapshot(scope,documents):
        return [{'id':row['id'],'current_dsl_hash':'dsl-before','next_dsl_hash':'dsl-after',
                 'pid':1234,'domain_id':900,'active':True}]
    monkeypatch.setattr(dsl,'target_snapshot',target_snapshot)
    monkeypatch.setattr(dsl,'broker',lambda message,timeout=60:{
        'bundle_hash':'compile-bundle','execution_capabilities':{},'ok':True})
    monkeypatch.setattr(controller,'close_runtime_gates',lambda rows:gate.append('closed'))
    def open_gate(value):
        gate.append('opened');trace.append('task_resumed')
    monkeypatch.setattr(controller,'open_runtime_gate',open_gate)

    applied=runtime.process(ident,ScriptedPolicyProvider())
    trace.insert(trace.index('activation_end'),'compile_end')
    current=dsl.current(row['id'])
    changed=current['documents'][0]['original_dsl']
    target_allowed='unless target "/w/0/private/file.txt"' in changed
    sibling_blocked='block read file "/w/0/private/**" if AGENT' in changed
    resumed=applied['state']=='applied' and gate==['closed','opened']

    assert runtime._source_lines(changed)==runtime._source_lines(document['original_dsl'])
    assert target_allowed and sibling_blocked and resumed
    assert trace==['task_tool_attempt','kernel_feedback','because_delivered','native_question','user_answer',
        'runtime_agent_start','patch_generated','compile_end','activation_end','query_verified',
        'semantic_probe_target_allowed','semantic_probe_sibling_blocked','task_resumed']
