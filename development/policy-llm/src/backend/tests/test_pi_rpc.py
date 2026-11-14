import json,os,sys
from agentscope_app.pi_rpc import drive

def test_pi_continuation_preserves_session_and_records_no_reasoning(tmp_path):
    script=tmp_path/'rpc.py';marker=tmp_path/'submitted'
    script.write_text("""import sys,json
from pathlib import Path
count=0
for line in sys.stdin:
 count+=1
 print(json.dumps({'type':'message_update','assistantMessageEvent':{'type':'thinking_delta','delta':'PRIVATE'}}),flush=True)
 if count==2:Path(sys.argv[1]).write_text('done')
 print(json.dumps({'type':'agent_settled'}),flush=True)
""")
    traces=[]
    result=drive([sys.executable,str(script),str(marker)],os.environ.copy(),'read and submit',lambda:{'submitted':marker.exists(),'submission':'absent'},traces.append,seconds=3)
    assert result['continuations']==1 and 'PRIVATE' not in json.dumps(traces)


def test_pi_timing_trace_records_public_phase_boundaries_without_message_content(tmp_path):
    script=tmp_path/'timed.py'
    script.write_text("""import sys,json
for line in sys.stdin:
 print(json.dumps({'type':'message_start','message':{'role':'assistant','private':'PRIVATE'}}),flush=True)
 print(json.dumps({'type':'tool_execution_start','toolName':'draft'}),flush=True)
 print(json.dumps({'type':'tool_execution_end','toolName':'draft','result':{}}),flush=True)
 print(json.dumps({'type':'message_end','message':{'role':'assistant','stopReason':'toolUse','private':'PRIVATE'}}),flush=True)
 print(json.dumps({'type':'agent_settled'}),flush=True)
""")
    traces=[]
    result=drive([sys.executable,str(script)],os.environ.copy(),'submit',lambda:{'submitted':True},
                 traces.append,seconds=3,record_timing=True)
    assert result['continuations']==0
    assert [event['kind'] for event in traces]==[
        'model_request','model_response_start','tool_start','tool_end','model_response_end']
    assert 'PRIVATE' not in json.dumps(traces)

def test_pi_deadline_terminates_silent_process(tmp_path):
    import pytest,time
    script=tmp_path/'silent.py';script.write_text('import time;time.sleep(20)')
    start=time.monotonic()
    with pytest.raises(ValueError,match='deadline'):drive([sys.executable,str(script)],os.environ.copy(),'submit',lambda:{'submitted':False},lambda _:None,seconds=.1)
    assert time.monotonic()-start<5

def test_provider_failure_is_not_misreported_as_missing_submission_or_reprompted(tmp_path):
    import pytest
    from agentscope_app.pi_rpc import PiProviderError
    script=tmp_path/'provider-error.py';prompts=tmp_path/'prompts'
    script.write_text("""import sys,json
from pathlib import Path
for line in sys.stdin:
 with Path(sys.argv[1]).open('a') as f:f.write('prompt\\n')
 print(json.dumps({'type':'message_end','message':{'role':'assistant','stopReason':'error','errorMessage':'402 PRIVATE_KEY PRIVATE_REQUEST'}}),flush=True)
 print(json.dumps({'type':'agent_settled'}),flush=True)
""")
    traces=[]
    with pytest.raises(PiProviderError,match='HTTP 402') as error:
        drive([sys.executable,str(script),str(prompts)],os.environ.copy(),'PRIVATE_INPUT',lambda:{'submitted':False},traces.append,seconds=3)
    assert error.value.http_status=='402' and prompts.read_text().splitlines()==['prompt']
    assert traces==[{'kind':'provider_failure','stop_reason':'error','http_status':'402','parameter_names':[]}]
    assert 'PRIVATE' not in json.dumps(traces) and 'PRIVATE' not in str(error.value)

def test_validated_submission_survives_failure_of_optional_final_provider_response(tmp_path):
    script=tmp_path/'accepted-error.py'
    script.write_text("import sys,json\nfor line in sys.stdin:\n print(json.dumps({'type':'message_end','message':{'role':'assistant','stopReason':'error','errorMessage':'402 PRIVATE'}}),flush=True)\n print(json.dumps({'type':'agent_settled'}),flush=True)\n")
    traces=[]
    result=drive([sys.executable,str(script)],os.environ.copy(),'submit',lambda:{'submitted':True},traces.append,seconds=3)
    assert result['continuations']==0 and traces[0]['http_status']=='402'


def test_runtime_submission_returns_before_optional_final_response(tmp_path):
    script=tmp_path/'submit-then-sleep.py';marker=tmp_path/'submitted'
    script.write_text("""import sys,json,time
from pathlib import Path
for line in sys.stdin:
 Path(sys.argv[1]).write_text('done')
 print(json.dumps({'type':'tool_execution_end','toolName':'submit_runtime_policy_patch','result':{}}),flush=True)
 time.sleep(20)
""")
    started=__import__('time').monotonic()
    result=drive([sys.executable,str(script),str(marker)],os.environ.copy(),'submit',
                 lambda:{'submitted':marker.exists()},lambda _:None,seconds=10,
                 stop_on_submission=True)
    assert result['protocol'].startswith('Pi RPC submission accepted')
    assert __import__('time').monotonic()-started < 2


def test_pi_retry_lifecycle_is_visible_in_public_trace(tmp_path):
    script=tmp_path/'retry.py'
    script.write_text("""import sys,json
for line in sys.stdin:
 print(json.dumps({'type':'auto_retry_start','attempt':1,'maxAttempts':3,'delayMs':2000}),flush=True)
 print(json.dumps({'type':'auto_retry_end','attempt':1,'success':False,'finalError':'PUBLIC'}),flush=True)
 print(json.dumps({'type':'agent_settled'}),flush=True)
""")
    traces=[]
    with __import__('pytest').raises(ValueError,match='submission'):
        drive([sys.executable,str(script)],os.environ.copy(),'submit',lambda:{'submitted':False},
              traces.append,seconds=3,repairs=0)
    assert [item['kind'] for item in traces]==['auto_retry_start','auto_retry_end']


def test_exhausted_server_workflow_stops_on_settlement_without_continuation(tmp_path):
    import pytest
    script=tmp_path/'settled.py'; marker=tmp_path/'prompts'
    script.write_text("""import sys,json
from pathlib import Path
for line in sys.stdin:
 with Path(sys.argv[1]).open('a') as f:f.write('prompt\\n')
 print(json.dumps({'type':'message_update','assistantMessageEvent':{'type':'thinking_delta','delta':'PRIVATE'}}),flush=True)
 print(json.dumps({'type':'agent_settled'}),flush=True)
""")
    traces=[]
    with pytest.raises(ValueError,match='validation repair budget exhausted: exact target exceeds'):
        drive([sys.executable,str(script),str(marker)],os.environ.copy(),'read and submit',
              lambda:{'submitted':False,'workflow_error':'Pi validation repair budget exhausted: exact target exceeds 64 bytes'},
              traces.append,seconds=3)
    assert marker.read_text().splitlines()==['prompt']
    assert traces==[]


def test_server_submission_wins_over_stale_workflow_error(tmp_path):
    script=tmp_path/'settled.py'
    script.write_text("import sys,json\nfor line in sys.stdin:print(json.dumps({'type':'agent_settled'}),flush=True)\n")
    result=drive([sys.executable,str(script)],os.environ.copy(),'submit',
                 lambda:{'submitted':True,'workflow_error':'stale budget diagnostic'},lambda _:None,seconds=3)
    assert result['continuations']==0


def test_settled_failure_retains_last_server_business_diagnostic(tmp_path):
    import pytest
    script=tmp_path/'settled.py'
    script.write_text("import sys,json\nfor line in sys.stdin:print(json.dumps({'type':'agent_settled'}),flush=True)\n")
    with pytest.raises(ValueError,match='server-validated submission: exact source was unread'):
        drive([sys.executable,str(script)],os.environ.copy(),'submit',
              lambda:{'submitted':False,'last_diagnostic':'exact source was unread'},lambda _:None,seconds=3,repairs=0)


def test_tool_budget_exhaustion_has_one_finalize_only_continuation(tmp_path):
    script=tmp_path/'settled.py';marker=tmp_path/'submitted';prompts=tmp_path/'prompts'
    script.write_text("""import sys,json
from pathlib import Path
for line in sys.stdin:
 with Path(sys.argv[2]).open('a') as f:f.write(json.loads(line).get('message','')+'\\n')
 if Path(sys.argv[2]).read_text().count('\\n')==2:Path(sys.argv[1]).write_text('done')
 print(json.dumps({'type':'agent_settled'}),flush=True)
""")
    traces=[]
    result=drive([sys.executable,str(script),str(marker),str(prompts)],os.environ.copy(),'investigate and submit',
                 lambda:{'submitted':marker.exists(),'force_finalize':True},traces.append,seconds=3)
    assert result['continuations']==1 and prompts.read_text().count('\n')==2
    assert any(t['kind']=='workflow_finalization' for t in traces)


def test_tool_budget_exhaustion_does_not_loop_after_finalize_continuation(tmp_path):
    import pytest
    script=tmp_path/'settled.py';prompts=tmp_path/'prompts'
    script.write_text("""import sys,json
from pathlib import Path
for line in sys.stdin:
 with Path(sys.argv[1]).open('a') as f:f.write('prompt\\n')
 print(json.dumps({'type':'agent_settled'}),flush=True)
""")
    with pytest.raises(ValueError,match='after tool budget exhaustion'):
        drive([sys.executable,str(script),str(prompts)],os.environ.copy(),'investigate and submit',
              lambda:{'submitted':False,'force_finalize':True},lambda _:None,seconds=3)
    assert prompts.read_text().splitlines()==['prompt','prompt']


def skill_process(tmp_path,mode):
    script=tmp_path/'skill-rpc.py'
    script.write_text("""import sys,json
mode=sys.argv[1]
for line in sys.stdin:
 v=json.loads(line);data={}
 if v['type']=='get_commands':
  data={'commands':([] if mode=='missing' else [{'name':'skill:policy-feedback','source':'skill'}])}
 elif v['type']=='prompt':
  assert v['message'].startswith('/skill:policy-feedback ')
  print(json.dumps({'type':'agent_settled'}),flush=True);continue
 elif v['type']=='get_messages':
  text='<skill name="policy-feedback" location="/pi/skills/policy-feedback/SKILL.md">\\nPUBLIC SKILL BODY\\n</skill>' if mode=='ok' else '/skill:policy-feedback unexpanded'
  data={'messages':[{'role':'user','content':[{'type':'text','text':text}]},{'role':'assistant','content':[{'type':'thinking','thinking':'PRIVATE'}]}]}
 print(json.dumps({'type':'response','id':v['id'],'success':True,'data':data}),flush=True)
""")
    return [sys.executable,str(script),mode]


def test_required_skill_needs_discovery_and_native_body_before_success(tmp_path):
    import pytest
    contract={'name':'policy-feedback','body':'PUBLIC SKILL BODY','metadata':{'mount':'/pi/skills/policy-feedback/SKILL.md'}}
    traces=[]
    for mode,error in [('missing','exclusively discovered'),('unexpanded','body was not admitted')]:
        with pytest.raises(ValueError,match=error):
            drive(skill_process(tmp_path,mode),os.environ.copy(),'submit',lambda:{'submitted':True},traces.append,seconds=3,required_skill=contract)
    result=drive(skill_process(tmp_path,'ok'),os.environ.copy(),'submit',lambda:{'submitted':True},traces.append,seconds=3,required_skill=contract)
    assert result['skill']['context_verified'] and result['skill']['discovery_verified']
    assert 'PRIVATE' not in json.dumps([traces,result])
