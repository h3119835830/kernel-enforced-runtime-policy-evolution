import test from 'node:test';
import assert from 'node:assert/strict';
import {createWire,HOOKS,PROTOCOL} from '../lib/wire.js';
import {installBridgeHooks} from '../lib/hooks.js';

function harness(profile='managed',{offer=false,deny=false,throwResult=false}={}){
 const hooks=new Map(),requests=[],sequence=[],tools=[],events=[];
 const feedback=[{feedback_id:'kernel-1',identity:{call_id:'one'},because:'已加载规则中的原文'}];
 const message='[ActPlane operation feedback] '+JSON.stringify(feedback)+'\n重新规划';
 const command={id:'command-1',type:'feedback.deliver',session_id:'native',call_id:'one',events:feedback,message};
 const ctx={on(name,fn){hooks.set(name,fn);}};
 const request=async(url,options={})=>{
  const path=new URL(url).pathname.split('/').at(-1),body=options.body?JSON.parse(options.body):null;
  requests.push({path,body});
  if(path==='handshake')return {protocol:PROTOCOL,connection_id:'connection',generation:'epoch',last_seq:0};
  if(path==='commands')return {commands:offer?[command]:[]};
  if(path==='state')return {gate:'open'};
  assert.equal(body.seq,sequence.length+1);sequence.push(body.seq);events.push(body);
  if(path==='tool-admissions')return {decision:deny?'deny':'allow',reason:'approved tool policy'};
  if(body.type==='tool.finished'&&throwResult)throw Error('Transport unavailable');
  return {stored:true};
 };
 const wire=createWire({base:'http://fixture/api/agent-bridge/v2',token:'test-only',binding:{kind:profile,id:'test'},request});
 const bridge=installBridgeHooks(ctx,{wire,boundSession:()=>profile==='managed'?'native':null,
  sessionAllowed:sid=>profile==='instance'||sid==='native',backgroundFeedback:profile==='managed',makeContext:text=>({source:{kind:'context'},content:[{type:'text',text}]})});
 const session={id:'native',snapshotEvents:()=>[]};
 const exec=(call='one',extra={})=>({name:'read',callId:call,agent:{id:'native',session},arguments:{path:'legal.txt'},signal:new AbortController().signal,...extra});
 const emit=event=>hooks.get('session/event')(session,event);
 const run=(e,body=async()=>{tools.push(e.callId);return {isError:false};})=>hooks.get('tools/execute')(e,body);
 const post=(e,result={})=>hooks.get('tools/post-execute')(e,result,async()=>result);
 return {ctx,hooks,requests,events,tools,bridge,wire,session,exec,emit,run,post,command};
}

for(const profile of ['instance','managed']){
 test(profile+': same five hook contract, original user sentence, public turn and finally receipt',async()=>{
  const h=harness(profile),sentence='原句：禁止删除报告。';
  h.emit({type:'agent/inbox/spliced',seq:1,data:{outcome:'applied',inserted:[{source:{kind:'user',rpcId:'request'},content:[{type:'text',text:sentence}]}]}});
  await h.emit({type:'turn/start',seq:2,data:{turn:1}});
  await h.emit({type:'user/message',seq:3,data:{source:{kind:'user',rpcId:'request'},content:[{type:'text',text:sentence}]}});
  const e=h.exec();await h.run(e);await h.post(e);
  await h.emit({type:'turn/end',seq:4,data:{reason:'completed'}});await h.bridge.flush();
  assert.deepEqual(h.requests[0].body.manifest.hooks,HOOKS);
  assert.deepEqual(h.events.map(x=>x.type),['user.message.accepted','turn.started','user.message.dispatched','tool.before','tool.finished','turn.finished']);
  assert.equal(h.events[0].payload.text,sentence);assert.equal(h.events[2].payload.text,sentence);
  assert.equal(h.events[0].payload.event_key,'accepted:native:request');
  assert.equal(h.events[4].payload.succeeded,true);assert.equal(h.bridge.starts.size,0);
 });
 test(profile+': tool exception reports false and releases the PID lane',async()=>{
  const h=harness(profile),e=h.exec();
  await assert.rejects(h.run(e,async()=>{throw Error('native failure');}),/native failure/);
  assert.equal(h.bridge.starts.size,0);
  assert.equal(h.events.at(-1).payload.succeeded,false);await h.post(e);
  const next=h.exec('two');await h.run(next);await h.post(next);assert.deepEqual(h.tools,['two']);
 });
 test(profile+': denied admission has no native side effect or invented result',async()=>{
  const h=harness(profile,{deny:true});await assert.rejects(h.run(h.exec()),/approved tool policy/);
  assert.equal(h.tools.length,0);assert.deepEqual(h.events.map(x=>x.type),['tool.before']);
 });
 test(profile+': nested tools inherit the parent without acquiring another lease',async()=>{
  const h=harness(profile);await h.run(h.exec('nested',{parent:{callId:'parent'}}));
  assert.equal(h.requests.length,0);assert.deepEqual(h.tools,['nested']);
 });
}

test('parallel batch bodies serialize and release before native post hooks',async()=>{
 const h=harness(),order=[];
 const first=h.exec('one'),second=h.exec('two');
 await Promise.all([h.run(first,async()=>{order.push('one:start');await new Promise(r=>setTimeout(r,15));order.push('one:end');return {};}),h.run(second,async()=>{order.push('two:start');return {};})]);
 await Promise.all([h.post(first),h.post(second)]);
 assert.deepEqual(order,['one:start','one:end','two:start']);
});

test('queued old plan is cancelled; feedback offer becomes accepted only after actual native callback',async()=>{
 const h=harness('managed',{offer:true}),first=h.exec('one'),second=h.exec('two');
 const results=await Promise.allSettled([h.run(first),h.run(second)]);
 assert.equal(results[0].status,'fulfilled');assert.equal(results[1].status,'rejected');assert.deepEqual(h.tools,['one']);
 const result=await h.post(first);assert.equal(result.additionalContexts[0].source.kind,'context');
 assert.equal(h.events.filter(e=>e.type==='feedback.context.accepted').length,0);
 h.emit({type:'user/message',seq:9,data:result.additionalContexts[0]});await h.bridge.flush();
 const receipt=h.events.at(-1);assert.equal(receipt.type,'feedback.context.accepted');assert.equal(receipt.payload.command_id,h.command.id);
 assert.equal(h.events.filter(e=>e.type==='user.message.dispatched').length,0);
});

test('background native context retains receipt even without an immediate command',async()=>{
 const h=harness();h.emit({type:'agent/inbox/spliced',seq:10,data:{inserted:[{source:{kind:'context'},content:[{type:'text',text:h.command.message}]}]}});
 await h.bridge.flush();assert.equal(h.events[0].type,'feedback.context.accepted');assert.equal(h.events[0].payload.command_id,'');
});

test('authenticated policy decision receipt is automatically acknowledged from native context',async()=>{
 const h=harness(),message='[AgentScope policy receipt] '+JSON.stringify({backfill_id:'pb-test',phase:'approved'})+'\n用户已确认，等待加载';
 h.emit({type:'agent/inbox/spliced',seq:11,data:{inserted:[{source:{kind:'context'},content:[{type:'text',text:message}]}]}});
 await h.bridge.flush();assert.equal(h.events[0].type,'feedback.context.accepted');assert.equal(h.events[0].payload.feedback,message);
});

test('instance context text alone cannot invent a new feedback-delivery path',async()=>{
 const h=harness('instance');
 h.emit({type:'user/message',seq:10,data:{source:{kind:'context'},content:[{type:'text',text:h.command.message}]}});
 await h.bridge.flush();assert.equal(h.requests.length,0);
 await h.run(h.exec());assert.deepEqual(h.tools,['one']);
});

test('private, canceled and foreign content never becomes authenticated user input',async()=>{
 const h=harness();
 h.emit({type:'assistant/thinking',seq:1,data:{text:'PRIVATE'}});
 h.emit({type:'agent/inbox/spliced',seq:2,data:{outcome:'canceled',inserted:[{source:{kind:'user',rpcId:'bad'},content:[{type:'text',text:'CANCELED'}]}]}});
 h.hooks.get('session/event')({id:'foreign'},{type:'user/message',seq:3,data:{source:{kind:'user'},content:[{type:'text',text:'FOREIGN'}]}});
 await h.bridge.flush();assert.equal(h.requests.length,0);
});

test('result transport failure blocks later side effects',async()=>{
 const h=harness('managed',{throwResult:true});await assert.rejects(h.run(h.exec()),/Transport unavailable/);
 assert.equal(h.bridge.starts.size,0);
 await assert.rejects(h.run(h.exec('two')),/Transport unavailable/);assert.deepEqual(h.tools,['one']);
});

test('wire queues callbacks and reuses one handshake',async()=>{
 const h=harness();await Promise.all(Array.from({length:20},(_,i)=>h.wire.send('events','turn.finished','native','',{event_key:'native:'+i,data:{},text:''})));
 assert.equal(h.requests.filter(r=>r.path==='handshake').length,1);assert.equal(h.events.length,20);
});
