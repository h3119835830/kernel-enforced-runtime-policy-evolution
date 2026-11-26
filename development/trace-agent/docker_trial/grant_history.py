"""Read completed foreground permission windows as historical evidence for a policy review."""
import json
import re
import shlex


def exception_targets(text):
    """Decode the controller's single open boundary, preserving the rest of its rule."""
    lines=text.splitlines()
    if len(lines)!=3:
        raise ValueError("expected one open clause")
    words=shlex.split(lines[1])
    if words[:3]!=["block","open","file"]:
        raise ValueError("expected an open boundary")
    split=words.index("unless") if "unless" in words else len(words)
    if split<len(words) and words[split+1] not in ("target","target-one-of"):
        raise ValueError("unexpected exception syntax")
    return (lines[0],words[:split],lines[2]),set(words[split+2:])


def completed_window(control, marker, review, calls, outcomes):
    """Join a trusted restore marker to its attested calls, kernel readbacks and tool result."""
    name=marker["episode"]
    if not re.fullmatch(r"event-[0-9]+",name):
        return None
    folder=control/name
    def load(filename):
        return json.loads((folder/filename).read_bytes())
    previous=load("request.json")
    origin=previous["call"]
    retry=load("retry.json")
    call_id=marker["id"]
    same_context=all(previous[key]==review[key] for key in ("binding","revision","p0_sha256"))
    if (not same_context or previous["denial"]["rule"]["name"]!=review["denial"]["rule"]["name"]
            or previous["denial"]["op"]!=review["denial"]["op"]
            or previous["denial"]["target"]!=marker["target"]
            or origin["id"] not in calls or call_id not in outcomes or call_id not in calls
            or origin!=calls[origin["id"]][1] or origin["id"]==call_id):
        return None
    step=calls[call_id][1]
    session=review["call"]["session"]
    if (session!=origin["session"] or session!=retry["session"] or session!=step["session"] or retry["id"]!=call_id
            or not retry["provider_attested"] or retry["args_sha256"]!=step["hash"]
            or retry["command"]!=step["command"]):
        return None
    outcome=outcomes[call_id]
    if (any(retry[key]!=outcome[key] for key in ("exit_code","test_summary","finished_ns","tool_status","diagnostics"))
            or not step["start_ns"]<=int(retry["finished_ns"])<=marker["time_ns"]):
        return None
    applied=load("apply.json")
    restored=load("restored.json")
    apply,active=applied["apply"],applied["readback"]
    undo,back=restored["rollback"],restored["restored"]
    initial=apply["previous"]
    uid="rule:"+review["denial"]["rule"]["name"]
    if (restored["apply"]!=apply or restored["readback"]!=active or
            any(edit["operation"]!="EDIT" or edit["target_id"]!=review["binding"]["domain_id"]
                or edit["source_rule_uid"]!=uid for edit in (apply,undo))
            or apply["active"]!=active or undo["active"]!=back
            or not all(readback["state"]=="active" and readback["source_rule_uid"]==uid
                       and readback["snapshot_id"]==review["binding"]["snapshot_id"] for readback in (active,back))
            or undo["previous"]!={k:active[k] for k in ("rule_hash","snapshot_id","revision")}
            or not initial["revision"]+1==active["revision"]==back["revision"]-1
            or not initial["rule_hash"]==back["rule_hash"]!=active["rule_hash"]):
        return None
    boundary,base=exception_targets((folder/"before.dsl").read_text(encoding="utf-8"))
    changed,targets=exception_targets((folder/"temporary.dsl").read_text(encoding="utf-8"))
    if boundary!=changed or not base<targets or marker["target"] not in targets-base:
        return None
    added=sorted(targets-base)
    later_edits=[{"tool":t["name"],"path":t.get("path")} for _,t in calls.values()
                 if t["start_ns"]>marker["time_ns"] and t["name"] in ("edit","write") and t["id"] in outcomes]
    return {"source":name+"/restored.json","retry_source":name+"/retry.json",
            "dsl_source":name+"/temporary.dsl","operation":"open","temporary_targets":added,
            "included_current_target":review["denial"]["target"] in added,"retry_call_id":call_id,
            "command":retry["command"],"workdir":step["cwd"],"exit_code":retry["exit_code"],
            "test_summary":retry["test_summary"],"tool_diagnostics":retry["diagnostics"][:4],
            "applied_revision":active["revision"],"restored_revision":back["revision"],
            "restored_ns":marker["time_ns"],"restored_to_baseline":True,
            "later_edit_or_write_calls":later_edits[-4:]}


def matching_windows(control, markers, req, calls, outcomes):
    if not markers:
        return []
    from controller import verification_step
    try:
        config=json.loads((control.parent/"bundle/trial.json").read_bytes())
    except (OSError,ValueError):
        return []
    if config.get("session")!=req["call"]["session"] or not verification_step(req["call"],config):
        return []
    recent=[]
    for marker in reversed(markers):
        step=calls.get(marker["id"])
        if step is None or not verification_step(step[1],config):
            continue
        try:
            item=completed_window(control,marker,req,calls,outcomes)
        except (OSError,ValueError,KeyError,TypeError,IndexError):
            continue
        if item:
            recent.append(item)
    # Keep the latest outcome both with and without the current target, even after many retries.
    chosen={}
    for item in recent:
        key=(item["included_current_target"],item["exit_code"]==0)
        chosen.setdefault(key,item)
    return sorted(chosen.values(),key=lambda item:item["restored_ns"])
