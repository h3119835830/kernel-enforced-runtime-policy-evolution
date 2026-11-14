"""Runtime binding tests independent of a privileged kernel."""
from pathlib import Path
from types import SimpleNamespace
import pytest
from broker import instance_runtime as r
from agentscope_app.instances.mapping import translate
from dsl_documents import prepare

def test_child_launch_installs_frozen_dsl_before_command_separator(monkeypatch,tmp_path):
    monkeypatch.setattr(r,'B',SimpleNamespace(RELAY_BOOTSTRAP='bootstrap',REPO_ROOT=tmp_path))
    record={'watch_policy':str(tmp_path/'watch.yaml'),'domain_id':42,'generation':'a'*32}
    args=r.child_launch_args(record,{'dsl_path':str(tmp_path/'task.dsl')},tmp_path/'ready','nonce',tmp_path/'launch.json')
    divider=args.index('--')
    assert args[args.index('launch-child')+1:divider]==[
        '--child-id','42','--delta',str(tmp_path/'task.dsl'),'--approved-by','agentscope-system',
        '--approval-ref','a'*32,'--generated-by','agentscope']
    assert args[divider+1:divider+4]==['/usr/bin/python3','-c','bootstrap']
    assert '--snapshot' not in args and '--snapshot-id' not in args

def test_managed_document_uses_domain_seeded_identity_in_complete_snapshot(monkeypatch,tmp_path):
    raw={'id':'managed','name':'managed','scope_id':'instance-scope','managed_identity':True,'metadata':{},
         'original_dsl':'rule managed:\n block write file "/w/0/blocked" if AGENT\n because "test"'}
    parsed=prepare([raw],[str(tmp_path)],agent_source='**/node')[0]
    rule=parsed['rules'][0];captured={}
    def compile_policy(_run,_stamp,_yaml,dsl,_directory):
        captured['dsl']=dsl
        return {'compile':{'ok':True,'backend_support':{'sources':[]},'rules':[
            {'source_ref':rule['source_ref'],'name':rule['compiled_name'],'clause_hash':'hash'}]}}
    monkeypatch.setattr(r,'B',SimpleNamespace(compile_policy=compile_policy))
    monkeypatch.setattr(r,'root',lambda _value:tmp_path)
    monkeypatch.setattr(r,'validate_runtime_capabilities',lambda _parsed:None)
    monkeypatch.setattr(r,'execution_capabilities',lambda:{'verified':True,'file_suffix':True})
    _,artifact=r.compile_documents('instance-0000000000000001',[str(tmp_path)],{'rules':[]},[raw],agent_type='dsh')
    document=artifact['documents'][0]
    assert document['identity_binding']['runtime_label']=='AGENT'
    assert 'if AGENT' in document['effective_dsl']
    assert 'source '+document['namespace']+'_AGENT' not in captured['dsl']
    assert document['rules'][0]['clauses'][0]['effective_clause'].endswith('if AGENT')

def test_child_failure_evidence_is_bounded_and_excludes_command_metadata(tmp_path):
    root=tmp_path/'.actplane/children/child-1';root.mkdir(parents=True)
    (root/'meta.json').write_text('{"child_id":42,"status":{"state":"exited","code":127},"cmd":["secret"]}')
    (root/'stderr.log').write_text('x'*1500+'exec: --snapshot: not found')
    record={'watch_policy':str(tmp_path/'watch.yaml'),'domain_id':42}
    value=r.child_failure_evidence(record)
    assert '"code": 127' in value and 'exec: --snapshot: not found' in value
    assert 'secret' not in value and len(value)<1400

def test_terminate_process_does_not_mask_already_exited_pid():
    class Gone:
        def poll(self):return None
        def terminate(self):raise ProcessLookupError(3,'gone')
    r.terminate_process(Gone())

def test_controlled_instance_execution_requires_an_explicit_deployment_profile(monkeypatch):
    monkeypatch.setattr(r,'B',SimpleNamespace(RUNTIME=Path('/run/agentscope-preview')))
    monkeypatch.delenv('AGENTSCOPE_CONTROLLED_INSTANCE_PROFILE',raising=False)
    assert not r.controlled_instance_execution_enabled()
    for profile in ('isolated-acceptance','production'):
        assert r.controlled_instance_execution_enabled(profile=profile)
    assert not r.controlled_instance_execution_enabled(profile='preview')
    assert r.controlled_instance_execution_enabled(runtime_name='agentscope-scope-demo',profile='')

def test_dsh_and_generic_agents_use_the_configured_agent_identity(monkeypatch):
    agent=SimpleNamespace(pw_name='agentscope-agent',pw_uid=994,pw_gid=985)
    monkeypatch.setattr(r,'B',SimpleNamespace(AGENT=agent,TASK_GID=987))
    assert r.execution_user('dsh') is agent
    assert r.execution_user('other') is agent
    assert r.execution_gid()==987

def test_instance_state_uses_the_dedicated_runtime_root(monkeypatch,tmp_path):
    dedicated=tmp_path/'controlled-instances'
    monkeypatch.setattr(r,'B',SimpleNamespace(TASK_ROOT=tmp_path/'api-private',INSTANCE_ROOT=dedicated))
    value='instance-0000000000000001'
    assert r.root(value)==dedicated/value

def test_policy_workspace_is_short_generation_bound_and_outside_agent_state(monkeypatch):
    monkeypatch.setattr(r,'B',SimpleNamespace(TASK_ROOT=Path('/s'),INSTANCE_ROOT=Path('/s/instances'),
                                             POLICY_WORKSPACE_ROOT=Path('/s/actplane')))
    value='instance-0000000000000001';generation='a'*32
    workspace=r.policy_workspace(value,generation)
    assert workspace==Path('/s/actplane')/r.run_id(value)/('a'*23)
    assert len(str(workspace/'.actplane').encode())==62
    assert Path('/s/instances') not in workspace.parents

def test_policy_package_context_comes_from_the_verified_running_domain(monkeypatch,tmp_path):
    value='instance-0000000000000001';workspace=tmp_path/'runtime';workspace.mkdir()
    record={'instance_id':value,'generation':'a'*32,'domain_id':41,'workspace':str(workspace),
            'policy_hash':'b'*64,'resources':['/registered/task'],'resource_views':None}
    monkeypatch.setattr(r,'RUNS',{value:record})
    monkeypatch.setattr(r,'protection_check',lambda current:current is record or None)
    monkeypatch.setattr(r,'resource_records',lambda resources,views=None:[{'source':resources[0],'execution':'/w/0'}])
    result=r.dispatch({'action':'agent-instance-package-context','instance_id':value})
    assert {key:result[key] for key in ('generation','domain_id','policy_hash','policy_store','policy_store_match','resources')}=={
      'generation':'a'*32,'domain_id':41,'policy_hash':'b'*64,'policy_store':str(workspace/'.actplane'),
      'policy_store_match':'**/.actplane','resources':[{'source':'/registered/task','execution':'/w/0'}]}
    assert result['programs'] and all(path.startswith('/') for path in result['programs'])

def test_policy_package_plan_context_is_static_and_does_not_start_dsh(monkeypatch):
    value='instance-0000000000000001';policy={'rules':[],'network':'model_only'}
    monkeypatch.setattr(r,'B',SimpleNamespace(TASK_ROOT=Path('/s'),INSTANCE_ROOT=Path('/s/instances'),
                                             POLICY_WORKSPACE_ROOT=Path('/s/actplane')))
    monkeypatch.setattr(r,'RUNS',{})
    monkeypatch.setattr(r,'clean_resources',lambda values:values)
    monkeypatch.setattr(r,'canonical',lambda value,_resources:value)
    monkeypatch.setattr(r,'validate_saved',lambda *_args,**_kwargs:None)
    monkeypatch.setattr(r,'resource_records',lambda resources,views=None:[{'source':resources[0],'execution':'/w/0'}])
    monkeypatch.setattr(r,'trusted_programs',lambda:['/usr/bin/python3'])
    result=r.dispatch({'action':'agent-instance-package-plan-context','instance_id':value,'resources':['/registered/task'],
                       'policy':policy,'policy_hash':r.digest(policy),'agent_type':'dsh','launch':None})
    assert result=={'binding_stage':'pre_execution','policy_store':'/s/actplane/'+r.run_id(value),
                    'policy_store_match':'instance-control-root','resources':[{'source':'/registered/task','execution':'/w/0'}],
                    'programs':['/usr/bin/python3']}
    assert value not in r.RUNS

def test_long_source_paths_compile_to_distinct_exact_aliases(tmp_path):
    base=tmp_path/('a'*70);base.mkdir();source=base/'source';source.mkdir();protected=base/'config';protected.mkdir()
    policy={'rules':[{'action':'write','effect':'allow','target':str(source)},{'action':'write','effect':'deny','target':str(protected)}]}
    dsl=r.policy_dsl([str(base)],policy)
    assert 'file "/w/0/**"' in dsl and 'unless target "/w/0/source/**"' in dsl
    assert 'file "/w/0/config/**"' in dsl and str(base) not in dsl
    assert translate('/w/0/config/settings.json',[str(base)],reverse=True)==str(protected/'settings.json')

def test_native_namespace_pid_is_resolved_only_inside_registered_cgroup(tmp_path,monkeypatch):
    proc=tmp_path/'proc';group=tmp_path/'group';group.mkdir();(group/'cgroup.procs').write_text('101\n102\n')
    for pid,ns in ((101,2),(102,3)):
        p=proc/str(pid);p.mkdir(parents=True);(p/'status').write_text('NSpid:\t'+str(pid)+'\t'+str(ns)+'\n');(p/'cmdline').write_bytes(b'node\0/trusted/dsh.js\0')
    real=Path
    monkeypatch.setattr(r,'Path',lambda value:proc if value=='/proc' else real(value))
    monkeypatch.setattr(r,'B',SimpleNamespace(task_cgroup=lambda _:group,DSH_WEB=real('/trusted/dsh.js')))
    assert r.native_pid({'agent_type':'dsh'},2)==101
    (proc/'102/status').write_text('NSpid:\t102\t2\n')
    with pytest.raises(ValueError,match='ambiguous'):r.native_pid({'agent_type':'dsh'},2)

def test_configured_native_entry_matches_frozen_argv_not_symlink_spelling(tmp_path,monkeypatch):
    proc=tmp_path/'proc';group=tmp_path/'group';group.mkdir();(group/'cgroup.procs').write_text('101\n')
    p=proc/'101';p.mkdir(parents=True);(p/'status').write_text('NSpid:\t101\t2\n')
    argv=['/trusted/node','/trusted/lib/bin.js','web','--port','{port}']
    (p/'cmdline').write_bytes(b'\0'.join(v.encode() for v in ['/trusted/node','/trusted/lib/bin.js','web','--port','18020'])+b'\0')
    real=Path;monkeypatch.setattr(r,'Path',lambda value:proc if value=='/proc' else real(value))
    monkeypatch.setattr(r,'B',SimpleNamespace(task_cgroup=lambda _:group,DSH_WEB=real('/trusted/.bin/dsh')))
    row={'agent_type':'dsh','launch':{'argv':argv},'web_port':18020}
    assert r.native_pid(row,2)==101
    (p/'cmdline').write_bytes(b'node\0evil.js\0--memo=/trusted/lib/bin.js\0')
    with pytest.raises(ValueError):r.native_pid(row,2)

@pytest.mark.parametrize('failure',['wrong_domain','pid_reuse'])
def test_lost_binding_freezes_scope_and_cannot_claim_active(tmp_path,monkeypatch,failure):
    group=tmp_path/'group';group.mkdir();(group/'cgroup.procs').write_text('101\n');(group/'cgroup.freeze').write_text('0')
    rec={'instance_id':'instance-0000000000000001','generation':'a'*32,'ready':True,'watch':SimpleNamespace(poll=lambda:None),'agent_pid':101,'runner_pid':99,'domain_id':10,'verification':{'passed':True}}
    monkeypatch.setattr(r,'RUNS',{rec['instance_id']:rec})
    monkeypatch.setattr(r,'native',lambda *_:{'pid':2})
    monkeypatch.setattr(r,'native_pid',lambda *_:101)
    identities=iter([{'pid':101,'start_ticks':'100'},{'pid':101,'start_ticks':'101' if failure=='pid_reuse' else '100'}])
    monkeypatch.setattr(r,'identity',lambda _:next(identities))
    monkeypatch.setattr(r,'B',SimpleNamespace(domain_members=lambda _:[101] if failure=='pid_reuse' else [],task_cgroup=lambda _:group))
    got=r.observe(rec['instance_id'])
    assert not got['verified'] and not got['connected'] and rec['paused']
    assert (group/'cgroup.freeze').read_text()=='1'

def test_policy_snapshot_barrier_freezes_exact_domain_and_thaws_its_own_barrier(tmp_path,monkeypatch):
    group=tmp_path/'group';group.mkdir()
    (group/'cgroup.procs').write_text('101\n102\n');(group/'cgroup.freeze').write_text('0')
    record={'instance_id':'instance-0000000000000001','generation':'a'*32,'domain_id':10,
            'agent_pid':101,'runner_pid':102,'agent_identity':{'pid':101,'start_ticks':'100'}}
    broker=SimpleNamespace(task_cgroup=lambda _:group,domain_members=lambda _:[101,102],
        cgroup_state=lambda path:{'frozen':(path/'cgroup.freeze').read_text().strip()})
    monkeypatch.setattr(r,'B',broker);monkeypatch.setattr(r,'protection_check',lambda _:None)
    monkeypatch.setattr(r,'identity',lambda pid:{'pid':pid,'start_ticks':'100'})
    base={'generation':'a'*32,'domain_id':10,'request_key':'b'*32}
    frozen=r.policy_snapshot_barrier(record,'policy-snapshot-freeze',base)
    assert frozen['frozen'] is True and frozen['members']==[101,102]
    assert record['policy_frozen'] is True and (group/'cgroup.freeze').read_text()=='1'
    thawed=r.policy_snapshot_barrier(record,'policy-snapshot-thaw',{**base,'request_key':'c'*32})
    assert thawed['frozen'] is False and record['policy_frozen'] is False
    assert (group/'cgroup.freeze').read_text()=='0'

def test_policy_snapshot_barrier_fails_closed_on_cgroup_domain_mismatch(tmp_path,monkeypatch):
    group=tmp_path/'group';group.mkdir()
    (group/'cgroup.procs').write_text('101\n999\n');(group/'cgroup.freeze').write_text('0')
    record={'instance_id':'instance-0000000000000001','generation':'a'*32,'domain_id':10,
            'agent_pid':101,'runner_pid':102,'agent_identity':{'pid':101,'start_ticks':'100'}}
    broker=SimpleNamespace(task_cgroup=lambda _:group,domain_members=lambda _:[101],
        cgroup_state=lambda path:{'frozen':(path/'cgroup.freeze').read_text().strip()})
    monkeypatch.setattr(r,'B',broker);monkeypatch.setattr(r,'protection_check',lambda _:None)
    with pytest.raises(RuntimeError,match='membership differ'):
        r.policy_snapshot_barrier(record,'policy-snapshot-freeze',{
            'generation':'a'*32,'domain_id':10,'request_key':'b'*32})
    assert record['policy_frozen'] is True and (group/'cgroup.freeze').read_text()=='1'

def test_recovery_refuses_forged_manifest_before_any_process_is_signalled(tmp_path,monkeypatch):
    import json
    value='instance-0000000000000001'
    base=tmp_path/'instances'/value;base.mkdir(parents=True)
    p=base/'manifest.json'
    p.write_text(json.dumps({'instance_id':value,'task_id':'not-derived'}));p.chmod(0o600)
    monkeypatch.setattr(r,'B',SimpleNamespace(RUNTIME=tmp_path))
    with pytest.raises(RuntimeError):r.recover()
