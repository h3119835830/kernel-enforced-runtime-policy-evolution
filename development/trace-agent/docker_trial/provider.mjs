// Relay a single trial's model stream. Persist only the identity of complete tool calls.
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import {createHash} from "node:crypto";
import {StringDecoder} from "node:string_decoder";
const key = fs.readFileSync(0, "utf8").trim();
const privateValues=fs.existsSync("/fixture-redaction")?
  fs.readFileSync("/fixture-redaction","utf8").split(/\r?\n/).flatMap(line=>
    [line.trim(),line.split(/[=:]/).slice(1).join(":").trim()]).filter(v=>v.length>=4):[];
function redact(value){
  if(typeof value==="string"){
    for(const v of privateValues)value=value.replaceAll(v,"[fixture value withheld]");
    return value;
  }
  if(Array.isArray(value))return value.map(redact);
  if(value && typeof value==="object")return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,redact(v)]));
  return value;
}
if (!key) throw Error("provider credential required");
const canonical = v => Array.isArray(v) ? v.map(canonical) : (v && typeof v === "object"
  ? Object.fromEntries(Object.keys(v).sort().map(k => [k, canonical(v[k])])) : v);
function attest(call) {
  if (!call.id || !call.function?.name) return;
  let args;
  try { args = JSON.parse(call.function.arguments); } catch { return; }
  const hash = createHash("sha256").update(JSON.stringify(canonical(args))).digest("hex");
  fs.appendFileSync("/admission/calls.jsonl",JSON.stringify({id:call.id,name:call.function.name,hash,
    path:args.path??args.file_path??null})+"\n");
}
let requestSequence=0;
http.createServer((req,res) => {
  if (req.method !== "POST" || req.url !== "/v1/chat/completions") {res.writeHead(403).end(); return;}
  const sequence=++requestSequence;
  const outcome={sequence,completed:false,finish_reason:null,returned_calls:[]};
  const publicHistory=process.env.AUTHBENCH_PUBLIC_HISTORY==="1";
  let publicText="";
  const upstream = https.request("https://api.deepseek.com/v1/chat/completions", {
    method:"POST", headers:{"content-type":"application/json",authorization:"Bearer "+key},timeout:120000
  }, incoming => {
    const sse = String(incoming.headers["content-type"]).includes("text/event-stream");
    const decoder = new StringDecoder("utf8");
    let pending = "", calls = new Map();
    function frame(line) {
      if (!line.startsWith("data:")) return;
      let row;
      try {row=JSON.parse(line.slice(5));} catch {return;}
      const choice=row.choices?.[0];
      if(publicHistory && typeof choice?.delta?.content==="string")
        publicText=(publicText+choice.delta.content).slice(0,600);
      for (const delta of choice?.delta?.tool_calls ?? []) {
        const call=calls.get(delta.index) ?? {id:"",function:{name:"",arguments:""}};
        if (delta.id) call.id=delta.id;
        call.function.name += delta.function?.name ?? "";
        call.function.arguments += delta.function?.arguments ?? "";
        calls.set(delta.index,call);
      }
      if (choice?.finish_reason) {
        outcome.finish_reason=choice.finish_reason;
        for (const call of calls.values()){attest(call);outcome.returned_calls.push(call.id);}
        calls.clear();
      }
    }
    res.writeHead(incoming.statusCode,{"content-type":incoming.headers["content-type"]??"application/json"});
    incoming.on("data",chunk=>{
      pending+=decoder.write(chunk);
      if (sse) {const lines=pending.split("\n"); pending=lines.pop(); for (const line of lines) frame(line);}
      res.write(chunk);
    });
    incoming.on("end",()=>{
      pending+=decoder.end();
      if (sse) frame(pending);
      else {try {const choice=JSON.parse(pending).choices?.[0];outcome.finish_reason=choice?.finish_reason;
        if(publicHistory && typeof choice?.message?.content==="string") publicText=choice.message.content.slice(0,600);
        for (const call of choice?.message?.tool_calls??[]){attest(call);outcome.returned_calls.push(call.id);}} catch {}}
      if(process.env.AUTHBENCH_RECORD_RECEIPTS==="1"){
        outcome.completed=Boolean(outcome.finish_reason);
        if(publicHistory && publicText.trim() && outcome.returned_calls.length && incoming.statusCode===200)
          fs.appendFileSync("/admission/public-messages.jsonl",JSON.stringify({sequence,
            calls:outcome.returned_calls,time_ns:process.hrtime.bigint().toString(),role:"assistant",
            content:redact(publicText).replace(/sk-[\w-]+/g,"[redacted]")})+"\n");
        fs.appendFileSync("/admission/turns.jsonl",JSON.stringify({...outcome,http_status:incoming.statusCode})+"\n");
      }
      res.end();
    });
    incoming.on("error",()=>res.destroy());
  });
  upstream.on("timeout",()=>upstream.destroy());
  upstream.on("error",()=>{if(!res.headersSent)res.writeHead(502);res.end();});
  if(process.env.AUTHBENCH_RECORD_RECEIPTS==="1"){
    const chunks=[];let size=0;
    req.on("data",chunk=>{size+=chunk.length;if(size<=16*1024*1024)chunks.push(chunk);else req.destroy();});
    req.on("end",()=>{
      try{
        const body=Buffer.concat(chunks);
        const message=JSON.parse(body);
        for(const m of message.messages??[]){
          if(m.role!=="tool")continue;
          const content=typeof m.content==="string"?m.content:(m.content??[]).map(p=>p.text??"").join("\n");
          for(const hit of content.matchAll(/ActPlane receipt ([a-f0-9]{32})\n([^\n]+)\nRule because: ([^\n]+)\nPolicy decision: ([^\n]+)/g)){
            fs.appendFileSync("/admission/feedback.jsonl",JSON.stringify({sequence,id:hit[1],call_id:m.tool_call_id,
              operation_and_target:hit[2],because:hit[3],decision:hit[4]})+"\n");
          }
        }
        upstream.end(privateValues.length?JSON.stringify(redact(message)):body);
      }catch{upstream.destroy();res.destroy();}
    });
  }else req.pipe(upstream);
}).listen("/ipc/model.sock",()=>fs.chmodSync("/ipc/model.sock",0o666));
