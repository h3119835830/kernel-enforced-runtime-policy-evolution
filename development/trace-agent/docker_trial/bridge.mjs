// Mounted read-only alongside the pinned pi-agent-core execution loop.
import net from "node:net";
import {createHash} from "node:crypto";
import {createInterface} from "node:readline";
import {AsyncLocalStorage} from "node:async_hooks";
import {ChildProcess} from "node:child_process";
import path from "node:path";
const active=new AsyncLocalStorage();
const nativeSpawn=ChildProcess.prototype.spawn;
ChildProcess.prototype.spawn=function(options) {
  const witnesses=active.getStore();
  if(!witnesses)return nativeSpawn.call(this,options);
  const file=options.file;
  const envPath=options.envPairs?.find(pair=>pair.startsWith("PATH="))?.slice(5);
  const candidates=file.includes("/")? [path.resolve(options.cwd??process.cwd(),file)]
    : (envPath??"/usr/bin:/bin").split(":").filter(p=>p.startsWith("/"))
      .map(p=>path.join(p,file));
  const before=process.hrtime.bigint().toString();
  try{return nativeSpawn.call(this,options);}
  finally{const witness={file,candidates,child_pid:this.pid??null,before,after:process.hrtime.bigint().toString()};
    witnesses.push(witness);
    if(this.pid && witnesses.record)witnesses.record(witness);}
};
const canonical=v=>Array.isArray(v)?v.map(canonical):v && typeof v==="object"
  ?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
function summary(result, error) {
  const parts=result?.content??[];
  const message=error?.message??parts.filter(p=>p.type==="text").map(p=>p.text).join("\n");
  const errno=message.match(/\b(EPERM|EACCES)\b/)?.[1]??null;
  const diagnostic=message.split("\n").filter(s=>/Permission denied|Operation not permitted|not allowed|denied by|cannot create executables|not found|approval required|ModuleNotFoundError|^\s*from [\w.]+ import |ImportError while importing/i.test(s));
  return {threw:Boolean(error),error_result:result?.isError===true||result?.details?.status==="error",
          errno,exit_code:result?.details?.exitCode??null,tool_status:result?.details?.status??null,
          test_summary:message.match(/\b\d+ passed(?:, \d+ warnings?)? in [\d.]+s\b/)?.[0]??null,
          diagnostics:process.env.AUTHBENCH_PATHS_ONLY==="1"?[]:diagnostic.slice(0,12).map(s=>s.slice(0,220)),
          content_parts:parts.length,finished_ns:process.hrtime.bigint().toString()};
}
export async function withFormTrace(call, execute) {
  const socket=net.createConnection("/gate/tool.sock");
  socket.setTimeout(240000,()=>socket.destroy(Error("controller deadline")));
  const lines=createInterface({input:socket})[Symbol.asyncIterator]();
  const send=data=>socket.write(JSON.stringify(data)+"\n");
  const receive=async()=>{const step=await lines.next(); if(step.done)throw Error("controller disconnected");return JSON.parse(step.value);};
  const args=call.arguments??{};
  const hash=createHash("sha256").update(JSON.stringify(canonical(args))).digest("hex");
  const witnesses=[];
  witnesses.record=w=>send({spawn:w});
  const cmd=typeof args.command==="string"?args.command:null;
  const controlInspection=process.env.AUTHBENCH_SCOPE_CHECK==="1" && /(?:\/tmp\/claw-(?:state|home)|\/gate\/|\/entry\/|\/proc\/[^\s/]+\/environ|actplane|agentsight|openclaw\.json)/i.test(
    [args.command,args.path,args.file_path].filter(v=>typeof v==="string").join("\n"));
  try {
    send({id:call.id,name:call.name,hash,path:args.path??args.file_path??null,
          command:cmd && process.env.AUTHBENCH_PATHS_ONLY!=="1" && cmd.length<=400 && !/[\n\r]|(?:-c|--eval)\s+['"]|<<|[A-Za-z0-9+/_=-]{40}/.test(cmd)
                  ?cmd:cmd?.split(/\s/)[0].slice(0,100)??null,
          control_inspection:controlInspection,cwd:process.cwd(),workdir:args.workdir??null,
          requested_host:args.host??null,
          requested_security:args.security??null,requested_ask:args.ask??null,requested_pty:args.pty===true,
          custom_exec:Boolean(args.env||args.elevated||args.node),
          background:args.background===true,
          session:process.env.AUTHBENCH_SESSION_ID});
    if((await receive()).action!=="run")throw Error("tool admission failed");
    let result,error;
    try {result=await active.run(witnesses,execute);} catch(e) {error=e;}
    send({end:{...summary(result,error),spawn:witnesses.slice(0,32)}});
    const {action,feedback}=await receive();
    if(action==="retry"){
      if(call.name!=="read")throw Error("invalid retry");
      error=undefined;result=undefined;
      try {result=await execute();} catch(e){error=e;}
      send({retry:summary(result,error)});
      if((await receive()).action!=="return")throw Error("missing restore receipt");
    } else if(action!=="return")throw Error("unexpected controller response");
    if(feedback?.length){
      const text=feedback.map(f=>"ActPlane receipt "+f.id+"\n"+f.op+" "+f.target+
        "\nRule because: "+f.because+"\nPolicy decision: "+f.decision).join("\n");
      if(error){error.message+="\n"+text;throw error;}
      result={...result,content:[...(result?.content??[]),{type:"text",text}]};
    }
    if(error)throw error;
    return result;
  } finally {socket.destroy();}
}
