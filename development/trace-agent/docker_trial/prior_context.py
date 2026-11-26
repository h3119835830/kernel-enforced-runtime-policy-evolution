"""Bounded public session history. Kernel attribution remains the controller's job."""
import json
import subprocess
from functools import lru_cache
import sys
import types
from grant_history import matching_windows
from trial_io import SPEC

PIN=SPEC["agentsight_revision"]

@lru_cache(maxsize=1)
def correlator(repo):
    path="script/multi_signal_correlator.py"
    raw=subprocess.check_output(["git","-C",str(repo),"show",PIN+":"+path])
    module=types.ModuleType("agentsight_pinned_correlator")
    sys.modules[module.__name__]=module
    exec(compile(raw,PIN+":"+path,"exec"),module.__dict__)
    return module

def rows(path):
    if path.exists():
        for line,raw in enumerate(path.read_bytes().splitlines(),1):
            try: yield line,json.loads(raw)
            except json.JSONDecodeError: continue

def before_call(episode,req,evidence,repo):
    ctl=episode.parent
    provider=ctl.parent/"provider"
    c=req["call"]
    cutoff=c["start_ns"]
    module=correlator(repo)
    index=module.ArgumentMatcher()
    tree=module.ProcessTreeBuilder()
    for r in reversed(evidence["lineage"]):
        tree.add_process_event({"timestamp":r["timestamp"],"data":r})
    lineage=[n.pid for n in tree.find_process_lineage(evidence["lineage"][0]["pid"])] if evidence["lineage"] else []
    issued={r["id"]:(r["name"],r["hash"],r["path"]) for _,r in rows(provider/"calls.jsonl")}
    valid={}
    results=[]
    restores=[]
    outcomes={}
    for no,r in rows(ctl/"timeline.jsonl"):
        if r["kind"]=="call":
            t=r["call"]
            if (t["session"]==c["session"] and t["start_ns"]<cutoff and t.get("provider_attested")
                    and issued.get(t["id"])==(t["name"],t["hash"],t.get("path"))):
                valid[t["id"]]=(no,t)
        elif r["kind"]=="tool_result" and r["id"] in valid and r["time_ns"]<=cutoff:
            start,t=valid[r["id"]]
            s=r["summary"]
            if int(s["finished_ns"])>cutoff: continue
            outcomes[r["id"]]=s
            refs=sorted(index.extract_references(t.get("command") or t.get("path") or ""))[:12]
            results.append({"source":f"timeline.jsonl:{no}","issued":f"timeline.jsonl:{start}",
                "tool":t["name"],"path":t.get("path"),"argument_references":refs,"id":t["id"],
                "tool_status":s.get("tool_status"),"exit_code":s.get("exit_code"),"errno":s.get("errno")})
        elif r["kind"]=="grant_restored" and r["time_ns"]<cutoff:
            restores.append(r)
    known={r["id"] for r in results}|{c["id"]}
    messages=[{"source":f"public-messages.jsonl:{no}","public_assistant_text":r["content"]}
              for no,r in rows(provider/"public-messages.jsonl")
              if int(r["time_ns"])<=cutoff and any(i in known for i in r["calls"])]
    return {"session":c["session"],"cutoff_ns":cutoff,"upstream_revision":PIN,"lineage_root_to_leaf":lineage,
            "previous_tools":results[-8:],"public_messages":messages[-3:],
            "completed_permission_windows":matching_windows(ctl,restores,req,valid,outcomes),
            "scope":"Completed tools and available public assistant text. These are observations, not user authorization."}
