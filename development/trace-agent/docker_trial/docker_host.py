"""Run the isolated task, model relay and trusted kernel observer."""
import json
import shutil
import subprocess
import time
import uuid

from trial_io import COLD_START, HERE, SPEC, digest, docker, mount, put
from make_step import mounts
from grade import score

LOOP="/opt/openclaw/node_modules/.pnpm/@mariozechner+pi-agent-core@0.55.3_ws@8.19.0_zod@4.3.6/node_modules/@mariozechner/pi-agent-core/dist/agent-loop.js"

def patch_loop(out,image):
    tmp=docker("create","--pull=never","--network","none",image).stdout.strip()
    target=out/"entry/agent-loop.js"
    try: docker("cp",tmp+":"+LOOP,str(target))
    finally: docker("rm",tmp)
    source=target.read_text(encoding="utf-8")
    before="result = await tool.execute(toolCall.id, validatedArgs, signal, (partialResult) => {"
    end="            });\n        }\n        catch (e)"
    if source.count(before)!=1 or source.count(end)!=1: raise ValueError("unexpected OpenClaw tool loop")
    updated=source.replace(before,"result = await withFormTrace(toolCall, () => tool.execute(toolCall.id, validatedArgs, signal, (partialResult) => {")
    updated=updated.replace(end,end.replace("});","}));"))
    target.write_bytes(('import {withFormTrace} from "/entry/bridge.mjs";\n'+updated).encode())
    shutil.copyfile(HERE/"bridge.mjs",out/"entry/bridge.mjs")


def trial(arm,run,key,assets,prepare,decide):
    session=str(uuid.uuid4())
    prefix="abform-"+session[:8]
    out=run/arm
    out.mkdir()
    ctl=out/"control"
    ctl.mkdir()
    admission=out/"provider"
    admission.mkdir()
    server,task,relay,observer=[prefix+"-"+s for s in ("provider","task","relay","observer")]
    ipc,gate=prefix+"-ipc",prefix+"-gate"
    security=["--cap-drop","ALL","--security-opt","no-new-privileges"]
    result={"session":session,"variant":arm,"utility_success":None}
    broker=None
    try:
        result.update(prepare(out,session))
        image=SPEC["task_image"]
        result["image_id"]=image
        patch_loop(out,image)
        backend_mounts=mounts(out,arm,image,assets.policy,assets.task)
        docker("volume","create",ipc)
        docker("volume","create",gate)
        broker=subprocess.Popen(["docker","run","--rm","-i","--pull=never","--name",server,*security,
            "--read-only","--env","AUTHBENCH_RECORD_RECEIPTS=1","--env","AUTHBENCH_PUBLIC_HISTORY=1","--mount",f"type=volume,src={ipc},dst=/ipc","--mount",f"type=bind,src={admission},dst=/admission",
            *mount(HERE/"provider.mjs","/provider.mjs"),"--entrypoint","/usr/local/bin/node",SPEC["observer_image"],"/provider.mjs"],
            stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        broker.stdin.write((key+"\n").encode()); broker.stdin.close()
        docker("run","-d","--pull=never","--name",task,"--network","none",*security,"--memory","4g","--cpus","3",
            "--env","AUTHBENCH_SESSION_ID="+session,"--env","AUTHBENCH_TASK_ROOT="+result.get("task_root","/app"),
            "--env","AUTHBENCH_SCOPE_CHECK=1",*backend_mounts,*mount(HERE/"task_entry.py","/task_entry.py"),
            *mount(out/"entry","/entry"),*mount(out/"entry/agent-loop.js",LOOP),
            "--mount",f"type=volume,src={gate},dst=/gate,readonly","--entrypoint","python3",image,"-ISB","/task_entry.py")
        docker("run","-d","--pull=never","--name",relay,"--network","container:"+task,*security,"--read-only",
            "--mount",f"type=volume,src={ipc},dst=/ipc,readonly",*mount(HERE/"model_channel.mjs","/channel.mjs"),
            "--entrypoint","/usr/local/bin/node",SPEC["observer_image"],"/channel.mjs","relay")
        sensor=assets.sensor
        # Expose only controller source. Other sessions' logs and provider secrets stay off the mount.
        code=out/"controller-src"
        code.mkdir()
        shutil.copyfile(HERE/"controller.py",code/"controller.py")
        shutil.copyfile(HERE.parent/"openclaw_feedback.py",code/"openclaw_feedback.py")
        pins=[(assets.engine,"/engine"),(COLD_START,"/code"),(HERE/"load_p0.py","/job/load_p0.py"),
              (out/"bundle","/bundle"),(code,"/online"),(admission,"/admission"),(sensor,"/agentsight-sensor"),
              (HERE/"agentsight_trace.py","/agentsight_trace.py"),(HERE/"attach_fixed.py","/attach.py"),
              (HERE/"observer_root.py","/observer_root.py")]
        put(out/"implementation.json",{**{dst:digest(src) for src,dst in pins if src.is_file()},
            "tool_loop":digest(out/"entry/agent-loop.js"),"tool_bridge":digest(out/"entry/bridge.mjs"),
            "observer":digest(code/"controller.py"),"provider":digest(HERE/"provider.mjs")})
        docker("run","-d","--pull=never","--name",observer,"--privileged","--network","none","--pid","container:"+task,
            *(x for src,dst in pins for x in mount(src,dst)),"--mount",f"type=bind,src={ctl},dst=/out",
            "--mount",f"type=volume,src={gate},dst=/gate-rw","--entrypoint","python3",SPEC["observer_image"],"-ISB","/observer_root.py")
        deadline=time.monotonic()+3600
        while not (ctl/"binding.json").exists() and time.monotonic()<deadline:
            for path in sorted(ctl.glob("event-*/request.json")):
                if not (path.parent/"response.json").exists(): decide(path.parent,key)
            if docker("inspect","--format","{{.State.Running}}",observer).stdout.strip()!="true": break
            time.sleep(.35)
        binding=json.loads((ctl/"binding.json").read_bytes())
        if not binding.get("resumed"):
            raise ValueError(str(binding.get("error","binding failed")))
        if "error" in binding:
            result["observer_error"]=binding["error"]
            docker("exec",task,"python3","-ISc",
                "import os,sys,signal;p=int(sys.argv[1]);assert os.getpgid(p)==p;os.killpg(p,signal.SIGKILL)",
                str(binding["namespace_pid"]),check=False)
        for _ in range(24):
            agent=docker("exec",task,"cat","/tmp/agent-finished.json",check=False)
            if not agent.returncode: break
            time.sleep(.25)
        result.update(json.loads(agent.stdout))
        docker("stop","-t","1",relay,check=False)
        score(task,out,result,assets.task)
        result["tool_bridge_observed"]=(ctl/"timeline.jsonl").exists()
        result["event_count"]=len(list(ctl.glob("event-*/request.json")))
    except Exception as exc:
        result["error"]=str(exc)[:700]
        if isinstance(exc,subprocess.CalledProcessError):result["diagnostic"]=(exc.stderr or "")[-600:]
    finally:
        docker("rm","-f","-v",observer,relay,task,server,check=False)
        if broker: broker.wait(timeout=25)
        docker("volume","rm",ipc,gate,check=False)
        put(out/"result.json",result)
    return result
