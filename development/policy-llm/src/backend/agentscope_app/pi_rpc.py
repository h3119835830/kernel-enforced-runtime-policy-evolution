"""Bounded Pi RPC lifecycle; never persist assistant/reasoning/provider streams."""
import json,os,queue,re,signal,subprocess,threading,time

class PiProviderError(ValueError):
    def __init__(self,reason,http_status=None):
        self.http_status=http_status;self.stop_reason=reason
        super().__init__('Pi provider request failed'+(' (HTTP '+http_status+')' if http_status else '')+'; no validated submission')

def drive(command,environment,prompt,status,trace,seconds=180,repairs=2,required_skill=None,
          record_timing=False,stop_on_submission=False):
    process=subprocess.Popen(command,env=environment,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    inbox=queue.Queue()
    def consume():
        for line in iter(process.stdout.readline,b''):
            try:inbox.put(json.loads(line))
            except (ValueError,UnicodeError):inbox.put({'type':'invalid_record'})
        inbox.put({'type':'process_exit'})
    def discard():
        while process.stderr.read(8192):pass
    readers=[threading.Thread(target=f,daemon=True) for f in (consume,discard)]
    for reader in readers:reader.start()
    def rpc(value):
        process.stdin.write((json.dumps(value)+'\n').encode());process.stdin.flush()
    request_number=0
    def send(message):
        nonlocal request_number
        rpc({'type':'prompt','message':message})
        if record_timing:
            request_number+=1;trace({'kind':'model_request','number':request_number})
    deadline=time.monotonic()+seconds;used=0;finalize_used=False
    discovered=False;verifying=False
    try:
        if required_skill:rpc({'type':'get_commands','id':'feedback-skill-discovery'})
        else:send(prompt)
        while time.monotonic()<deadline:
            current=status()
            if current.get('cancelled'):raise ValueError('Pi analysis interrupted')
            try:event=inbox.get(timeout=min(.5,max(.01,deadline-time.monotonic())))
            except queue.Empty:continue
            typ=event.get('type')
            if record_timing and typ=='message_start':
                message=event.get('message',{})
                if message.get('role')=='assistant':trace({'kind':'model_response_start'})
            if typ=='message_end' and event.get('message',{}).get('role')=='assistant':
                message=event['message'];reason=message.get('stopReason')
                if record_timing:trace({'kind':'model_response_end','stop_reason':reason})
                if reason in ('error','aborted'):
                    raw=message.get('errorMessage') or ''
                    if not isinstance(raw,str):raw=''
                    status_code=re.match(r'\s*(?:HTTP\s*)?([45]\d\d)\b',raw)
                    fields=[field for field in ('tool_choice','max_tokens','tools','thinking','response_format','reasoning_effort') if field in raw]
                    public={'kind':'provider_failure','stop_reason':reason,'http_status':status_code.group(1) if status_code else None,'parameter_names':fields}
                    trace(public)
                    if not status().get('submitted'):
                        raise PiProviderError(reason,status_code.group(1) if status_code else None)
            if typ=='response' and event.get('id')=='feedback-skill-discovery':
                skills=[c.get('name') for c in event.get('data',{}).get('commands',[]) if c.get('source')=='skill']
                if not event.get('success') or skills!=['skill:'+required_skill['name']]:
                    raise ValueError('Pi required feedback skill was not exclusively discovered')
                discovered=True
                send('/skill:'+required_skill['name']+' '+prompt)
                continue
            if typ=='response' and event.get('id')=='feedback-skill-context':
                # Inspect only public user inputs. Never persist provider or assistant streams.
                messages=event.get('data',{}).get('messages',[])
                inputs=[''.join(c.get('text','') for c in m.get('content',[]) if c.get('type')=='text')
                        if isinstance(m.get('content'),list) else m.get('content','')
                        for m in messages if m.get('role')=='user']
                marker='<skill name="'+required_skill['name']+'" location="'+required_skill['metadata']['mount']+'">'
                if not event.get('success') or not inputs or not inputs[0].startswith(marker) or required_skill['body'] not in inputs[0]:
                    raise ValueError('Pi feedback skill body was not admitted into native context')
                return {'continuations':used,'protocol':'Pi RPC agent_settled; server submission verified',
                        'skill':{'name':required_skill['name'],'discovery_verified':discovered,'context_verified':True}}
            if typ=='tool_execution_start':
                trace({'kind':'tool_start','tool':event.get('toolName'),'args':event.get('args',{})})
            if typ=='tool_execution_end':
                result=event.get('result',{});error=bool(event.get('isError') or result.get('isError'))
                trace({'kind':'tool_end','tool':event.get('toolName'),'error':error,'diagnostic':(' '.join(x.get('text','') for x in result.get('content',[]) if x.get('type')=='text')[:2500] if error else None)})
                if stop_on_submission and not error and status().get('submitted'):
                    return {'continuations':used,
                            'protocol':'Pi RPC submission accepted; optional final response skipped'}
            if typ in ('auto_retry_start','auto_retry_end'):
                trace({'kind':typ,'number':event.get('attempt'),
                       'error':typ=='auto_retry_end' and not event.get('success',False)})
            if typ=='response' and not event.get('success'):raise ValueError('Pi RPC command rejected')
            if typ in ('invalid_record','process_exit'):raise ValueError('Pi RPC process exited before submission')
            if typ=='agent_settled':
                current=status()
                if current.get('submitted'):
                    if not required_skill:return {'continuations':used,'protocol':'Pi RPC agent_settled; server submission verified'}
                    if not verifying:
                        verifying=True;rpc({'type':'get_messages','id':'feedback-skill-context'})
                    continue
                if current.get('workflow_error'):raise ValueError(current['workflow_error'])
                if current.get('force_finalize'):
                    if finalize_used:
                        raise ValueError('Pi settled without a server-validated submission after tool budget exhaustion')
                    finalize_used=True;used+=1
                    trace({'kind':'workflow_finalization','number':used,'diagnostic':{
                        'force_finalize':True,'remaining_tool_calls':0,'allowed_next_tools':['submit_analysis']}})
                    send('Control-plane workflow state: the tool budget is exhausted. Do not call any tool except submit_analysis. '
                         'Submit the existing server-verified candidates now; if none can be submitted, use an empty configurations array and report exact questions and gaps. '
                         'No task execution, approval, loading, or new investigation is authorized.')
                    continue
                if used>=repairs:
                    diagnostic=current.get('last_diagnostic')
                    raise ValueError('Pi settled without a server-validated submission'+(': '+str(diagnostic)[:2000] if diagnostic else ''))
                used+=1;diagnostic={k:v for k,v in current.items() if k not in ('cancelled','submitted')}
                trace({'kind':'workflow_continuation','number':used,'diagnostic':diagnostic})
                send('Control-plane workflow state: '+json.dumps(diagnostic)+'. The evidence and candidate workflow is incomplete. Continue the same conversation using the registered tools; correct diagnostics and submit. No task execution or approval is authorized.')
        raise ValueError('Pi exceeded its bounded analysis deadline')
    finally:
        process.stdin.close()
        if process.poll() is None and stop_on_submission and status().get('submitted'):
            try:os.killpg(process.pid,signal.SIGTERM);process.wait(timeout=.5)
            except (ProcessLookupError,subprocess.TimeoutExpired):
                if process.poll() is None:os.killpg(process.pid,signal.SIGKILL);process.wait()
        elif process.poll() is None:
            try:process.wait(timeout=3)
            except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);process.wait()
        for reader in readers:reader.join(timeout=1)
