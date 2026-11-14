import {createRequire} from 'node:module';
import {mkdir,writeFile} from 'node:fs/promises';
import {resolve,join} from 'node:path';
import {homedir} from 'node:os';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';

const runtimeModules=process.env.CODEX_NODE_MODULES || join(homedir(),'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules');
const require=createRequire(pathToFileURL(join(runtimeModules,'playwright/package.json')));
const {chromium}=require('playwright');
const root=resolve(import.meta.dirname,'..'),output=join(root,'acceptance/global-policy-feedback-20261030');
await mkdir(output,{recursive:true});
const now='2026-10-30T12:00:00+08:00',rule={rule_uid:'r-runtime-write-0001',title:'受保护目录写入限制',layer:'runtime',rule_hash:'a'.repeat(64),dsl:'rule deny-protected-write:\n  block write file "/w/0/protected/**" if true\n  because "保护发布目录"'};
const candidate={id:'pc-'+'1'.repeat(32),kind:'runtime',expected_version:4,base_runtime_version_id:'rv-current',target_baseline_version_id:'bv-current',candidate_digest:'b'.repeat(64),trace_id:'trace-feedback-1',state:'pending',created_at:now,operations:[{op:'edit',rule_uid:rule.rule_uid,before:rule,rule:{...rule,title:'受保护目录写入限制（精确文件例外）',dsl:rule.dsl.replace(' if true',' if true unless target "/w/0/protected/report.md"')}}],source:{program_name:'Codex 受控实例',control_status:'内核阻断反馈；全局候选待人工确认',feedback_hook_id:'pf-'+'2'.repeat(32),session_id:'session-42',call_id:'call-write-7',blocked_target:'/w/0/protected/report.md'},snapshot:{digest:'b'.repeat(64),rule_count:1,dsl:rule.dsl}};
const state={state_revision:4,phase:'ready',original_registered:false,original_version_id:null,current_baseline:{id:'bv-current',sequence:1,rule_count:0,policy_digest:'c'.repeat(64),rules:[]},current_runtime:{id:'rv-current',sequence:3,snapshot_id:9,rule_count:1,rules:[rule]},baselines:[{id:'bv-current',sequence:1,rule_count:0,policy_digest:'c'.repeat(64),created_at:now}],runtime_versions:[],convergence:{verified:2,total:2}};
const hook={id:candidate.source.feedback_hook_id,instance_id:'instance-codex',generation:'d'.repeat(32),kernel_event_id:91,session_id:'session-42',call_id:'call-write-7',operation:'write',target:'/w/0/protected/report.md',candidate_id:candidate.id,trace_id:candidate.trace_id,state:'candidate_pending',offer_state:'admitted',created_at:now,context:{session_id:'session-42',source_rule:{rule_uid:rule.rule_uid}}};
const trace={id:candidate.trace_id,kind:'runtime_change',source:candidate.source,baseline_before_id:'bv-current',runtime_before_id:'rv-current',state:'candidate',created_at:now,candidate,events:[{seq:1,kind:'candidate',status:'accepted',created_at:now,details:{}},{seq:2,kind:'kernel_feedback_hook',status:'accepted',created_at:now,details:{feedback_hook_id:hook.id,kernel_event_id:91,context_hash:'e'.repeat(64),candidate_requires_operator_confirmation:true,global_scope:true}}],execution_results:{tool_result_count:0,kernel_hit_count:0,tool_results:[],kernel_results:[]}};
const browser=await chromium.launch({channel:'chrome',headless:true});
const results=[];
try{
 for(const width of [1440,900]){
  const page=await browser.newPage({viewport:{width,height:1050}});
  await page.route('**/api/**',route=>{
   const path=new URL(route.request().url()).pathname;
   const body=path==='/api/security/policy-state'?state:path==='/api/security/policy-feedback'?{hooks:[hook]}:path==='/api/security/policy-evolution'?{traces:[{...trace,events:undefined,candidate:undefined,operations:candidate.operations,result:null}]}:path==='/api/security/policy-evolution/'+candidate.trace_id?trace:path==='/api/console/agents'?{instances:[]}:path==='/api/status'?{broker:{available:true},bpf_lsm:true,kernel:'test'}:path==='/api/console/summary'?{stats:{},tasks:[]}:{items:[],records:[]};
   return route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(body)});
  });
  await page.goto('http://127.0.0.1:4179/?view=strategies&systemTab=evolution');
  await page.getByRole('heading',{name:'阻断反馈 Hook'}).waitFor();
  const text=await page.locator('main').innerText();
  for(const expected of ['全局收敛','受保护目录写入限制','阻断反馈 Hook','待人工确认','上下文已接收','完整策略演化 Trace'])assert.ok(text.includes(expected),expected);
  const size=await page.evaluate(()=>({viewport:innerWidth,document:document.documentElement.scrollWidth}));
  assert.ok(size.document<=size.viewport,JSON.stringify(size));
  await page.screenshot({path:join(output,`policy-feedback-${width}.png`),fullPage:true});
  await page.getByText('Codex 受控实例',{exact:true}).click();
  await page.getByRole('dialog',{name:'策略演化 Trace'}).waitFor();
  const drawer=await page.getByRole('dialog',{name:'策略演化 Trace'}).innerText();
  for(const expected of ['反馈 Hook','原阻断对象','全局；不是当前会话专属权限','Hook 冻结证据','确认全局热替换'])assert.ok(drawer.includes(expected),expected);
  await page.screenshot({path:join(output,`policy-feedback-trace-${width}.png`),fullPage:true});
  results.push({width,...size,passed:true});await page.close();
 }
 await writeFile(join(output,'checks.json'),JSON.stringify({fixture:'synthetic-local-only',results},null,2));
 console.log(JSON.stringify(results));
}finally{await browser.close();}
