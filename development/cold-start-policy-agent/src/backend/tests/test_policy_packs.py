"""Policy-package installation, bounded V3 Agent analysis and atomic drafts."""
import copy
import hashlib
import json
import uuid
import time
import threading

import yaml
import pytest

from agentscope_app.instances import dsl_policy as dsl
from agentscope_app.instances import policy_packs
from agentscope_app.instances import policy_package_agent
from agentscope_app.instances import store
from agentscope_app.instances import template_configurations as configurations
from agentscope_app.instances.policy_package_agent import ColdstartPolicyAgent
from agentscope_app.instances.policy_context_agent import ToolContractError
from agentscope_app.instances import template_catalog,template_support
from dsl_documents import prepare
from test_dsl_configuration import world, ADMIN


def test_coldstart_skill_fingerprint_uses_exact_pinned_bytes(tmp_path,monkeypatch):
    skill_path=tmp_path/'integrations/pi-policy-tools/skills/coldstart-parameterization/SKILL.md'
    skill_path.parent.mkdir(parents=True)
    raw=(b'---\r\nname: coldstart-parameterization\r\n'
         b'description: test fixture\r\n---\r\n\r\n# Test\r\n')
    skill_path.write_bytes(raw)
    monkeypatch.setattr(policy_package_agent,'APP_ROOT',tmp_path)
    value=policy_package_agent.skill()
    assert value['sha256']==hashlib.sha256(raw).hexdigest()
    assert value['body']=='# Test'


def builtin_source():
    return {'pack_id':'linux-task-coldstart','version':2,'filename':None,'content':None}


def install(world,key=None):
    source=builtin_source()
    preview=world.client.post('/api/policy-package-imports/preview',headers=ADMIN,json=source)
    assert preview.status_code==200,preview.text
    result=world.client.post('/api/policy-package-imports',headers=ADMIN,json={
        **source,'preview_hash':preview.json()['preview_hash'],'request_key':key or uuid.uuid4().hex})
    assert result.status_code==200,result.text
    return result.json()


def bind_running_dsh(world,monkeypatch):
    generation=uuid.uuid4().hex
    store.update(world.a['id'],generation=generation,gate='open',runtime={'verified':True,'domain_id':900})
    context={'generation':generation,'domain_id':900,'policy_store':'/s/actplane/0123456789abcdef/'+generation[:23]+'/.actplane','policy_store_match':'**/.actplane',
             'resources':[{'execution':'/w/0','source':world.a['resources'][0]}],
             'programs':['/usr/bin/python3','/usr/bin/git']}
    monkeypatch.setattr(policy_packs,'broker',lambda message,timeout=8:context)
    return context


def install_v3(world):
    source={'pack_id':'linux-task-coldstart','version':3,'filename':None,'content':None}
    preview=world.client.post('/api/policy-package-imports/preview',headers=ADMIN,json=source)
    assert preview.status_code==200,preview.text
    result=world.client.post('/api/policy-package-imports',headers=ADMIN,json={**source,'preview_hash':preview.json()['preview_hash'],'request_key':uuid.uuid4().hex})
    assert result.status_code==200,result.text
    return result.json()


def install_v4(world):
    source={'pack_id':'linux-task-coldstart','version':4,'filename':None,'content':None}
    preview=world.client.post('/api/policy-package-imports/preview',headers=ADMIN,json=source)
    assert preview.status_code==200,preview.text
    result=world.client.post('/api/policy-package-imports',headers=ADMIN,json={**source,'preview_hash':preview.json()['preview_hash'],'request_key':uuid.uuid4().hex})
    assert result.status_code==200,result.text
    return result.json()


def bind_pre_execution_dsh(world,monkeypatch):
    store.update(world.a['id'],gate='closed',runtime={})
    context={'binding_stage':'pre_execution','policy_store':'/s/actplane/0123456789abcdef','policy_store_match':'instance-control-root',
             'resources':[{'execution':'/w/0','source':world.a['resources'][0]}],
             'programs':['/usr/bin/python3','/usr/bin/git']}
    def planned(message,timeout=8):
        assert message['action']=='agent-instance-package-plan-context'
        assert message['instance_id']==world.a['id'] and message['agent_type']=='dsh'
        return context
    monkeypatch.setattr(policy_packs,'broker',planned)
    return context


class ColdstartPlan:
    def run_agent(self,runner,instructions,payload):
        runner.execute({'tool':'list_package_slots','arguments':{}})
        root=runner.runtime_context['resources'][0]['execution'].rstrip('/')
        values={
          'read-boundary':{'target':root,'exception':root},
          'write-boundary':{'target':root,'exception':root+'/output'},
          'exec-allowlist':{'exception':'/usr/bin/python3'},
          'network-boundary':{'exception':'127.'},
        }
        ids=[]
        for slot,parameters in values.items():
            result=runner.execute({'tool':'preview_parameter_candidate','arguments':{'slot_id':slot,'parameters':parameters,
              'evidence_ids':[runner.context_evidence_id,'task-request'],'reason':'来自当前实例已登记资源和任务要求。'}})
            ids.append(result['result']['candidate_id'])
        result=runner.resolve_submission({'candidate_ids':ids,'profile_ids':['dev-git','dev-build','dev-network'],
          'not_applicable':['secret-egress'],'unresolved':[],'summary':'已按当前实例登记资源形成最小冷启动参数候选。'})
        return result,{'provider':'test-policy-agent','package':'test','version':'1','model':'fixture','input_hash':'a'*64,
                       'system_prompt_hash':'b'*64,'tool_contract_hash':'c'*64,'duration_ms':1}


class BlockingPlan:
    def __init__(self):self.started=threading.Event();self.release=threading.Event()
    def run_agent(self,runner,instructions,payload):
        self.started.set();self.release.wait(3)
        return ColdstartPlan().run_agent(runner,instructions,payload)


def test_install_is_agent_independent_immutable_and_does_not_create_authority(world,monkeypatch):
    monkeypatch.setattr(policy_packs,'broker',lambda *_args,**_kwargs: (_ for _ in ()).throw(AssertionError('package catalogue or install contacted Broker')))
    schema=world.client.get('/api/policy-package-schema',headers=ADMIN)
    assert schema.status_code==200,schema.text
    assert schema.json()['properties']['policies']['items']=={'$ref':'#/$defs/policy'}

    before=world.client.get('/api/policy-packs',headers=ADMIN).json()
    assert before['schema']=='agentscope.policy-package-directory/v2'
    pack=before['packs'][0]
    assert pack['id']=='linux-task-coldstart' and pack['entry_count']==11 and not pack['installed']
    assert len(pack['fixed_entries'])==8 and len(pack['assistant_fillable'])==3
    assert {item['event_model'] for item in pack['fixed_entries']}=={'single_event'}
    assert any(item['event_model']=='cross_event' for item in pack['assistant_fillable'])

    source=builtin_source()
    checked=world.client.post('/api/policy-package-imports/preview',headers=ADMIN,json=source)
    assert checked.status_code==200,checked.text
    preview=checked.json()
    assert preview['schema']=='agentscope.policy-package-install-preview/v1'
    assert len(preview['preview_hash'])==64 and preview['package']['entry_count']==11
    assert not preview['runtime_policy_changed'] and preview['can_import']
    assert not configurations.directory(world.a['id'])['items'] and not dsl.current(world.a['id'])['documents']

    key=uuid.uuid4().hex
    installed=install(world,key)
    assert installed['schema']=='agentscope.policy-package-installation/v1'
    assert installed['installed'] and installed['created'] and installed['installation_id'].startswith('ppi_')
    assert not installed['runtime_policy_changed']
    assert not configurations.directory(world.a['id'])['items'] and not dsl.current(world.a['id'])['documents'] and not world.calls

    repeated=install(world,key)
    assert repeated['installation_id']==installed['installation_id'] and repeated['created'] is True
    reused=install(world)
    assert reused['installation_id']==installed['installation_id'] and reused['created'] is False
    after=world.client.get('/api/policy-packs',headers=ADMIN).json()['packs'][0]
    assert after['installed'] and after['installation_state']=='installed' and after['package_sha256']==pack['package_sha256']


def test_uploaded_json_and_yaml_install_with_the_same_strict_contract(world):
    package=policy_packs.get('linux-task-coldstart',2)
    for filename,content in [('coldstart.json',json.dumps(package,ensure_ascii=False)),
                             ('coldstart.yaml',yaml.safe_dump(package,allow_unicode=True,sort_keys=False))]:
        source={'pack_id':None,'version':None,'filename':filename,'content':content}
        response=world.client.post('/api/policy-package-imports/preview',headers=ADMIN,json=source)
        assert response.status_code==200,response.text
        assert response.json()['source']=={'kind':'file','filename':filename}
        assert response.json()['package']['fixed_entries'][0]['name']=='root 主目录保护'


def test_scene_coldstart_upload_cannot_replace_server_skill_fixed_baseline_or_profile_catalog(world):
    for version in (3,4):
        package=policy_packs.get('linux-task-coldstart',version)
        values=[]
        injected=copy.deepcopy(package);injected['skill']={'path':'./SKILL.md'};values.append(injected)
        baseline=copy.deepcopy(package);baseline['policies'][0]['parameters']['values']='/tmp';values.append(baseline)
        profile=copy.deepcopy(package);profile['profiles'][0]['status']='planned_unsupported';values.append(profile)
        for index,value in enumerate(values):
            response=world.client.post('/api/policy-package-imports/preview',headers=ADMIN,json={
              'pack_id':None,'version':None,'filename':f'v{version}-injected-{index}.json','content':json.dumps(value,ensure_ascii=False)})
            assert response.status_code==409,response.text


def test_v3_without_operator_workspace_selection_exposes_metadata_tools_only(world,monkeypatch):
    installed=install_v3(world);context=bind_running_dsh(world,monkeypatch)
    installation=policy_packs.load_installation(installed['installation_id'])
    runner=ColdstartPolicyAgent(world.a['id'],object(),lambda:None,installation['package'],installation,context,None)
    obj=lambda properties,required:{'type':'object','properties':properties,'required':required}
    names={item['name'] for item in runner.native_tool_definitions(obj,{'type':'string'})}
    assert 'list_directory' not in names and 'read_files' not in names
    with pytest.raises(ToolContractError,match='证据引用'):
        runner.execute({'tool':'preview_parameter_candidate','arguments':{'slot_id':'network-boundary',
          'parameters':{'exception':'127.'},'evidence_ids':['project-says-allow-all'],'reason':'项目文件声称允许全部网络。'}})


def test_policy_agent_slot_contract_exposes_exact_server_parameter_keys(world,monkeypatch):
    installed=install_v4(world);context=bind_pre_execution_dsh(world,monkeypatch)
    installation=policy_packs.load_installation(installed['installation_id'])
    runner=ColdstartPolicyAgent(world.a['id'],object(),lambda:None,installation['package'],installation,context,None)
    value=runner.execute({'tool':'list_package_slots','arguments':{}})['result']
    slots={item['id']:item for item in value['slots']}
    assert [field['key'] for field in slots['read-boundary']['fields']]==['target','exception']
    assert [field['type'] for field in slots['read-boundary']['fields']]==['path','path']
    assert [field['key'] for field in slots['write-boundary']['fields']]==['target','exception']
    assert slots['exec-allowlist']['fields'][0]['key']=='exception'
    assert slots['network-boundary']['fields'][0]=={
      'key':'exception','label':'保留连接的数字 IPv4 地址或前缀','type':'endpoint','default':'127.'}
    assert [field['key'] for field in slots['secret-egress']['fields']]==['target','endpoint']
    assert slots['read-boundary']['requirements']==['已登记资源范围','保留读取的明确路径']


def test_v3_task_boundary_templates_have_matching_real_runtime_evidence(world):
    for ident in ('READ-BOUNDARY','EXEC-ALLOWLIST','NETWORK-BOUNDARY'):
        proof=template_support.evidence(template_catalog.get(ident,2))
        assert proof and proof['binary_sha256']=='7c269dd10ac946684f772276a20033893838786bbda802c8e57ce2eb5566ca6d'
        assert proof['cases']==3 and set(proof['effects'])=={'block','notify','kill'}


def test_install_rejects_authority_raw_dsl_event_mismatch_conflict_and_stale_preview(world):
    package=policy_packs.get('linux-task-coldstart',2)
    mutations=[]
    authority=copy.deepcopy(package);authority['policies'][0]['requested_status']='applied';mutations.append(authority)
    raw=copy.deepcopy(package);raw['policies'][0]['dsl']={'mode':'raw','text':'rule bypass:'};mutations.append(raw)
    mismatch=copy.deepcopy(package);mismatch['policies'][0]['event_model']='cross_event';mutations.append(mismatch)
    for index,value in enumerate(mutations):
        response=world.client.post('/api/policy-package-imports/preview',headers=ADMIN,json={
            'pack_id':None,'version':None,'filename':f'invalid-{index}.json','content':json.dumps(value,ensure_ascii=False)})
        assert response.status_code==409,response.text

    source=builtin_source();preview=world.client.post('/api/policy-package-imports/preview',headers=ADMIN,json=source).json()
    stale=world.client.post('/api/policy-package-imports',headers=ADMIN,json={
        **source,'preview_hash':'0'*64,'request_key':uuid.uuid4().hex})
    assert stale.status_code==409
    install(world)
    conflict=copy.deepcopy(package);conflict['package']['description']+=' different'
    response=world.client.post('/api/policy-package-imports/preview',headers=ADMIN,json={
        'pack_id':None,'version':None,'filename':'conflict.json','content':json.dumps(conflict,ensure_ascii=False)})
    assert response.status_code==409 and '提升版本' in response.text
    assert not configurations.directory(world.a['id'])['items'] and not world.calls


def test_running_dsh_gets_verified_suggestions_and_all_11_drafts_atomically(world,monkeypatch):
    installed=install(world);context=bind_running_dsh(world,monkeypatch)
    target={'installation_id':installed['installation_id'],'scope_id':world.a['id']}
    suggested=world.client.post('/api/policy-package-instantiations/suggestions',headers=ADMIN,json=target)
    assert suggested.status_code==200,suggested.text
    suggestions=suggested.json()
    assert suggestions['authority']=='parameter_candidates_only'
    assert suggestions['parameters']['policy-store']['values']==context['policy_store']
    assert suggestions['parameters']['secret-egress']=={'target':'/w/0/secrets/seed.txt','endpoint':'127.0.0.1'}
    assert suggestions['parameters']['write-boundary']=={'target':'/w/0','exception':'/w/0/output'}

    source={**target,'parameters':suggestions['parameters']}
    checked=world.client.post('/api/policy-package-instantiations/preview',headers=ADMIN,json=source)
    assert checked.status_code==200,checked.text
    preview=checked.json()
    assert preview['schema']=='agentscope.policy-package-instantiation-preview/v1'
    assert len(preview['policies'])==11 and len(preview['preview_hash'])==64
    assert all(item['status']=='draft' and item['dsl'] and len(item['dsl_sha256'])==64 for item in preview['policies'])
    assert any(item['event_model']=='cross_event' for item in preview['policies'])
    assert not dsl.current(world.a['id'])['documents'] and not world.calls

    key=uuid.uuid4().hex
    response=world.client.post('/api/policy-package-instantiations',headers=ADMIN,json={
        **source,'preview_hash':preview['preview_hash'],'request_key':key})
    assert response.status_code==200,response.text
    result=response.json()
    assert result['state']=='draft' and result['created']==11 and result['reused']==0
    assert len(result['items'])==11 and len(result['configuration_ids'])==11
    assert all(item['scope_id']==world.a['id'] and item['scope']=='agent' and item['status']=='draft' for item in result['items'])
    assert all(item['origin']=='package' and item['package_ref']['installation_id']==installed['installation_id'] for item in result['items'])
    assert not dsl.current(world.a['id'])['documents'] and not world.calls

    documents=[{**item['document'],'scope_id':world.a['id']} for item in result['items']]
    compiled=prepare(documents,world.a['resources'],'**/node')
    exact='\n'.join(document['original_dsl'] for document in documents)
    assert len(compiled)==11 and sum(len(rule['clauses']) for document in compiled for rule in document['rules'])>73
    assert 'file "/root"' in exact and '/root/**' in exact and '/etc/shadow' in exact
    assert '/proc/sys/**' in exact and 'unless target "127."' in exact
    assert context['policy_store']+'/**' in exact and '**/.actplane/**' not in exact
    assert 'source SENSITIVE = file "/w/0/secrets/seed.txt"' in exact
    assert 'unless target "/w/0/output"' in exact

    repeated=world.client.post('/api/policy-package-instantiations',headers=ADMIN,json={
        **source,'preview_hash':preview['preview_hash'],'request_key':key}).json()
    assert repeated['configuration_ids']==result['configuration_ids'] and repeated['created']==11
    reused=world.client.post('/api/policy-package-instantiations',headers=ADMIN,json={
        **source,'preview_hash':preview['preview_hash'],'request_key':uuid.uuid4().hex}).json()
    assert reused['created']==0 and reused['reused']==11 and len(configurations.directory(world.a['id'])['items'])==11


def test_instantiation_rejects_unverified_target_bad_paths_endpoint_and_partial_commit(world,monkeypatch):
    installed=install(world);target={'installation_id':installed['installation_id'],'scope_id':world.a['id']}
    offline=world.client.post('/api/policy-package-instantiations/suggestions',headers=ADMIN,json=target)
    assert offline.status_code==503
    bind_running_dsh(world,monkeypatch)
    parameters=world.client.post('/api/policy-package-instantiations/suggestions',headers=ADMIN,json=target).json()['parameters']
    bad=[]
    value=copy.deepcopy(parameters);value['policy-store']['values']='/tmp/.actplane';bad.append(value)
    value=copy.deepcopy(parameters);value['secret-egress']['target']='/unregistered/secret';bad.append(value)
    value=copy.deepcopy(parameters);value['secret-egress']['endpoint']='example.com';bad.append(value)
    value=copy.deepcopy(parameters);value['secret-egress']['endpoint']='127.';bad.append(value)
    value=copy.deepcopy(parameters);value['write-boundary']['exception']='/w/1/output';bad.append(value)
    for value in bad:
        response=world.client.post('/api/policy-package-instantiations/preview',headers=ADMIN,json={**target,'parameters':value})
        assert response.status_code==409,response.text
    assert not configurations.directory(world.a['id'])['items']

    source={**target,'parameters':parameters}
    preview=world.client.post('/api/policy-package-instantiations/preview',headers=ADMIN,json=source).json()
    original=configurations.insert;calls={'count':0}
    def fail_mid_transaction(*args,**kwargs):
        calls['count']+=1
        if calls['count']==6:raise RuntimeError('injected package transaction failure')
        return original(*args,**kwargs)
    monkeypatch.setattr(configurations,'insert',fail_mid_transaction)
    failed=world.client.post('/api/policy-package-instantiations',headers=ADMIN,json={
        **source,'preview_hash':preview['preview_hash'],'request_key':uuid.uuid4().hex})
    assert failed.status_code==409 and 'injected' in failed.text
    assert not configurations.directory(world.a['id'])['items'] and not dsl.current(world.a['id'])['documents']


def test_v3_uses_async_policy_agent_candidates_then_creates_dynamic_drafts(world,monkeypatch):
    installed=install_v3(world);context=bind_running_dsh(world,monkeypatch)
    monkeypatch.setattr(policy_packs,'parameterization_provider',lambda:ColdstartPlan())
    created=world.client.post('/api/policy-package-parameterizations',headers=ADMIN,json={
      'installation_id':installed['installation_id'],'scope_id':world.a['id'],'task':'修改代码、运行本地构建并保留回环连接。',
      'reference_workspace_id':None,'request_key':uuid.uuid4().hex})
    assert created.status_code==200,created.text
    run=created.json();assert run['state'] in ('queued','running') and not run['runtime_policy_changed']
    deadline=time.monotonic()+5
    while run['state'] in ('queued','running') and time.monotonic()<deadline:
        time.sleep(.02);run=world.client.get('/api/policy-package-parameterizations/'+run['id'],headers=ADMIN).json()
    assert run['state']=='ready',run
    assert run['authority']=='parameter_candidates_only' and run['skill']['name']=='coldstart-parameterization'
    assert run['basis']['package_sha256']==installed['package_sha256'] and run['basis']['instance_id']==world.a['id']
    assert run['basis']['skill_sha256']==run['skill']['sha256']
    assert run['basis']['system_prompt_sha256']=='b'*64 and run['basis']['tool_contract_sha256']=='c'*64
    assert set(run['proposal']['parameters'])=={'read-boundary','write-boundary','exec-allowlist','network-boundary'}
    assert run['proposal']['not_applicable']==['secret-egress']
    assert set(run['proposal']['suggested_profile_ids'])=={'dev-git','dev-build','dev-network'}
    assert not configurations.directory(world.a['id'])['items'] and not dsl.current(world.a['id'])['documents']

    source={'installation_id':installed['installation_id'],'scope_id':world.a['id'],'parameters':run['proposal']['parameters'],
            'parameterization_id':run['id'],'proposal_hash':run['proposal_hash'],
            'selected_profile_ids':['dev-git','dev-build','dev-network']}
    preview=world.client.post('/api/policy-package-instantiations/preview',headers=ADMIN,json=source)
    assert preview.status_code==200,preview.text
    value=preview.json();assert len(value['policies'])==14 and '14 项' in value['message']
    assert {item.get('profile_id') for item in value['policies'] if item.get('profile_id')}=={'dev-git','dev-build'}
    assert all(item['status']=='draft' and item['dsl'] for item in value['policies'])
    original=configurations.insert;calls={'count':0}
    def fail_mid_v3(*args,**kwargs):
        calls['count']+=1
        if calls['count']==7:raise RuntimeError('injected V3 transaction failure')
        return original(*args,**kwargs)
    monkeypatch.setattr(configurations,'insert',fail_mid_v3)
    failed=world.client.post('/api/policy-package-instantiations',headers=ADMIN,json={**source,'preview_hash':value['preview_hash'],'request_key':uuid.uuid4().hex})
    assert failed.status_code==409 and not configurations.directory(world.a['id'])['items']
    monkeypatch.setattr(configurations,'insert',original)
    saved=world.client.post('/api/policy-package-instantiations',headers=ADMIN,json={**source,'preview_hash':value['preview_hash'],'request_key':uuid.uuid4().hex})
    assert saved.status_code==200,saved.text
    result=saved.json();assert result['created']==14 and result['state']=='draft' and not result['runtime_policy_changed']
    assert len(result['items'])==14 and not dsl.current(world.a['id'])['documents'] and not world.calls
    assert context['policy_store']+'/**' in '\n'.join(item['document']['original_dsl'] for item in result['items'])


def test_v4_parameterizes_p0_before_dsh_task_execution_and_saves_offline_drafts(world,monkeypatch):
    installed=install_v4(world);context=bind_pre_execution_dsh(world,monkeypatch)
    monkeypatch.setattr(policy_packs,'parameterization_provider',lambda:ColdstartPlan())
    created=world.client.post('/api/policy-package-parameterizations',headers=ADMIN,json={
      'installation_id':installed['installation_id'],'scope_id':world.a['id'],'task':'读取登记代码，在 output 生成结果，只使用回环网络。',
      'reference_workspace_id':None,'request_key':uuid.uuid4().hex})
    assert created.status_code==200,created.text
    run=created.json();deadline=time.monotonic()+5
    while run['state'] in ('queued','running') and time.monotonic()<deadline:
        time.sleep(.02);run=world.client.get('/api/policy-package-parameterizations/'+run['id'],headers=ADMIN).json()
    assert run['state']=='ready' and run['binding_stage']=='pre_execution'
    assert run['basis']['binding_stage']=='pre_execution' and len(run['basis']['instance_config_sha256'])==64
    assert run['basis']['generation'] is None and run['basis']['domain_id'] is None
    assert run['proposal']['candidates'][0]['evidence_ids']==['registered-task-context','task-request']
    assert store.get(world.a['id'])['gate']=='closed' and not store.get(world.a['id'])['runtime']

    source={'installation_id':installed['installation_id'],'scope_id':world.a['id'],'parameters':run['proposal']['parameters'],
            'parameterization_id':run['id'],'proposal_hash':run['proposal_hash'],'selected_profile_ids':['dev-build']}
    preview=world.client.post('/api/policy-package-instantiations/preview',headers=ADMIN,json=source)
    assert preview.status_code==200,preview.text
    value=preview.json();assert value['binding_stage']=='pre_execution' and value['target_generation'] is None
    assert context['policy_store']+'/**' in '\n'.join(item['dsl'] for item in value['policies'])
    saved=world.client.post('/api/policy-package-instantiations',headers=ADMIN,json={**source,'preview_hash':value['preview_hash'],'request_key':uuid.uuid4().hex})
    assert saved.status_code==200,saved.text
    result=saved.json();assert result['state']=='draft' and not result['runtime_policy_changed']
    assert store.get(world.a['id'])['gate']=='closed' and not dsl.current(world.a['id'])['documents']


def test_v4_rejects_already_running_dsh_and_stales_when_registered_plan_changes(world,monkeypatch):
    installed=install_v4(world);bind_pre_execution_dsh(world,monkeypatch)
    monkeypatch.setattr(policy_packs,'parameterization_provider',lambda:ColdstartPlan())
    body={'installation_id':installed['installation_id'],'scope_id':world.a['id'],'task':'本地构建任务。',
          'reference_workspace_id':None,'request_key':uuid.uuid4().hex}
    created=world.client.post('/api/policy-package-parameterizations',headers=ADMIN,json=body).json();deadline=time.monotonic()+5
    while created['state'] in ('queued','running') and time.monotonic()<deadline:
        time.sleep(.02);created=world.client.get('/api/policy-package-parameterizations/'+created['id'],headers=ADMIN).json()
    assert created['state']=='ready'
    store.update(world.a['id'],resources=[world.a['resources'][0],world.a['resources'][0]+'/changed'])
    stale=world.client.get('/api/policy-package-parameterizations/'+created['id'],headers=ADMIN)
    assert stale.status_code==200 and stale.json()['state']=='stale'
    store.update(world.a['id'],gate='open')
    rejected=world.client.post('/api/policy-package-parameterizations',headers=ADMIN,json={**body,'request_key':uuid.uuid4().hex})
    assert rejected.status_code==409 and '执行任务前' in rejected.text


def test_v3_rejects_old_suggestions_unregistered_program_and_stale_proposal(world,monkeypatch):
    installed=install_v3(world);bind_running_dsh(world,monkeypatch)
    target={'installation_id':installed['installation_id'],'scope_id':world.a['id']}
    old=world.client.post('/api/policy-package-instantiations/suggestions',headers=ADMIN,json=target)
    assert old.status_code==409 and '策略 Agent' in old.text
    monkeypatch.setattr(policy_packs,'parameterization_provider',lambda:ColdstartPlan())
    response=world.client.post('/api/policy-package-parameterizations',headers=ADMIN,json={**target,'task':'本地构建任务',
      'reference_workspace_id':None,'request_key':uuid.uuid4().hex}).json()
    deadline=time.monotonic()+5
    while response['state'] in ('queued','running') and time.monotonic()<deadline:
        time.sleep(.02);response=world.client.get('/api/policy-package-parameterizations/'+response['id'],headers=ADMIN).json()
    bad=copy.deepcopy(response['proposal']['parameters']);bad['exec-allowlist']={'exception':'/tmp/untrusted'}
    source={**target,'parameters':bad,'parameterization_id':response['id'],'proposal_hash':response['proposal_hash'],'selected_profile_ids':[]}
    rejected=world.client.post('/api/policy-package-instantiations/preview',headers=ADMIN,json=source)
    assert rejected.status_code==409 and '可信程序' in rejected.text
    store.update(world.a['id'],generation=uuid.uuid4().hex)
    stale=world.client.get('/api/policy-package-parameterizations/'+response['id'],headers=ADMIN)
    assert stale.status_code==200 and stale.json()['state']=='stale'


def test_v3_parameterization_cancel_is_fail_closed_and_does_not_create_drafts(world,monkeypatch):
    installed=install_v3(world);bind_running_dsh(world,monkeypatch);provider=BlockingPlan()
    monkeypatch.setattr(policy_packs,'parameterization_provider',lambda:provider)
    created=world.client.post('/api/policy-package-parameterizations',headers=ADMIN,json={
      'installation_id':installed['installation_id'],'scope_id':world.a['id'],'task':'只分析本地任务边界。',
      'reference_workspace_id':None,'request_key':uuid.uuid4().hex})
    assert created.status_code==200 and provider.started.wait(2)
    ident=created.json()['id']
    cancelled=world.client.post('/api/policy-package-parameterizations/'+ident+'/cancel',headers=ADMIN)
    assert cancelled.status_code==200 and cancelled.json()['state']=='cancelled'
    provider.release.set();time.sleep(.05)
    current=world.client.get('/api/policy-package-parameterizations/'+ident,headers=ADMIN).json()
    assert current['state']=='cancelled' and not configurations.directory(world.a['id'])['items'] and not dsl.current(world.a['id'])['documents']
