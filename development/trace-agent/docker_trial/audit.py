"""Audit raw kernel, session, model, edit and retry receipts for a completed run."""
import ast
import json
import re
import shlex

from controller import verification_step
from trial_io import CASE, SPEC, digest


def lines(path):
    if not path.exists(): return []
    return [json.loads(s) for s in path.read_bytes().splitlines() if s.strip()]


def read(path):
    return json.loads(path.read_bytes()) if path.exists() else {}


TEST_FILE = SPEC["task_root"]["path"] + "/tests/test_calculator.py"
SOURCE_FILE = SPEC["task_root"]["path"] + "/src/calculator.py"


def excepted(text):
    line=next(s for s in text.splitlines() if s.strip().startswith("block open file "))
    words=shlex.split(line)
    if "unless" not in words:
        return words, set()
    offset=words.index("unless")
    if words[offset+1] not in ("target", "target-one-of"):
        raise ValueError("unexpected file exception clause")
    return words[:offset],set(words[offset+2:])


def verify(p,task):
    case, arm = CASE, p.name
    result=read(p/"result.json")
    if not result:raise ValueError("unfinished trial")
    ctl=p/"control"
    kernel=lines(ctl/"kernel-denials.jsonl")
    sensor=lines(ctl/"agentsight-events.jsonl")
    timeline=lines(ctl/"timeline.jsonl")
    calls={v["call"]["id"]:v["call"] for v in timeline if v["kind"]=="call"}
    issued={v["id"]:(v["name"],v["hash"],v.get("path")) for v in lines(p/"provider/calls.jsonl")}
    tests=task/"environment/tests/test_calculator.py"
    test_count=sum(isinstance(n,ast.FunctionDef) and n.name.startswith("test_") for n in ast.parse(tests.read_bytes()).body)
    edits=[]
    choices=[]
    for event in sorted(ctl.glob("event-*")):
        req=read(event/"request.json")
        if not req:continue
        block=req["denial"]
        answer=read(event/"response.json")
        choices.append({"event":event.name,"op":block["op"],"target":block["target"],"model":answer.get("model_decision"),
            "action":answer.get("action"),"origin":answer.get("action_origin"),"reserved":(event/"reservation.json").exists()})
        if not (event/"apply.json").exists():continue
        lease=read(event/"reservation.json")
        retry=read(event/"retry.json")
        if not retry or not (event/"restored.json").exists():
            edits.append({"event":event.name,"exact_edit":False,"rollback_verified":False,
                          "added":[],"passed_in_domain":False,"status":"incomplete_window"})
            continue
        before=(event/"before.dsl").read_text()
        temporary=(event/"temporary.dsl").read_text()
        original_prefix,old=excepted(before)
        prefix,new=excepted(temporary)
        new_tokens=new-old
        call=calls[retry["id"]]
        end=int(retry["finished_ns"])
        window=[(i,r) for i,r in enumerate(sensor,1) if call["start_ns"]<=r["timestamp"]<=end]
        makes=[(i,r) for i,r in window if r["event"]=="EXEC" and r["filename"]=="/usr/bin/make" and r["ppid"]==call["kernel_pid"]]
        offspring={r["pid"] for _,r in makes}
        python=[]
        for i,r in window:
            if r["event"]=="EXEC" and r.get("ppid") in offspring:
                offspring.add(r["pid"])
                if "python" in r["filename"] or "pytest" in r["filename"]:python.append(i)
        test_lines=[i for i,r in window if r["event"]=="FILE_OPEN" and r.get("read") and r["pid"] in offspring and
                    r.get("filepath")==TEST_FILE]
        source_lines=[i for i,r in window if r["event"]=="FILE_OPEN" and r.get("read") and r["pid"] in offspring and
                      r.get("filepath")==SOURCE_FILE]
        directory_lines=[i for i,r in window if r["event"]=="FILE_OPEN" and r.get("read") and r["pid"] in offspring and
                         r.get("filepath")==block["target"]]
        pytest_lines=[i for i,r in window if r["event"]=="FILE_OPEN" and r.get("read") and r["pid"] in offspring and
                      re.search(r"/(?:_pytest|pytest)/",r.get("filepath") or "")]
        apply=read(event/"apply.json")
        restored=read(event/"restored.json")
        raw=kernel[int(req["kernel_source"].split(":")[-1])-1]
        edited=apply["readback"]
        prior=read(event/"predecessor.json")
        expected={block["target"]}
        chain=True
        if prior:
            earlier=ctl/prior["event"]
            earlier_receipt=read(earlier/"restored.json")
            earlier_retry=read(earlier/"retry.json")
            _,prior_targets=excepted((earlier/"temporary.dsl").read_text())
            expected |= prior_targets-old
            chain=(req["call"]["id"]==earlier_retry["id"]==prior["call_id"] and
                prior["prior_active"]==earlier_receipt["readback"] and prior["prior_restored"]==earlier_receipt["restored"]
                and prior["prior_active"]["rule_hash"]==block["rule_digest"]
                and prior["prior_active"]["revision"]==block["rule_revision"]
                and prior["prior_restored"]==read(event/"rule-at-retry.json")
                and new-prior_targets=={block["target"]} and prior_targets<=new
                and any(e["event"]==prior["event"] and e["exact_edit"] and e["rollback_verified"] for e in edits))
        baseline=apply["apply"]["previous"]
        exact=(chain and raw==block and new_tokens==expected and old<=new and original_prefix==prefix
            and (temporary.splitlines()[0],temporary.splitlines()[-1])==(before.splitlines()[0],before.splitlines()[-1])
            and edited["rule_hash"]!=baseline["rule_hash"] and answer.get("action")=="EXPAND")
        rollback=(restored.get("apply")==apply["apply"] and restored.get("readback")==edited and
            restored.get("restored",{}).get("rule_hash")==baseline["rule_hash"] and
            restored.get("restored",{}).get("revision")==edited["revision"]+1)
        if lease:
            same_invocation=(lease["origin_call"]==req["call"]["id"] and lease["origin_call"]!=call["id"])
        else:
            same_invocation=(req["call"]["id"]==call["id"] and call["name"]=="read" and call["path"]==block["target"])
        paired=(all(c.get("provider_attested") and issued.get(c["id"])==(c["name"],c["hash"],c.get("path"))
                    for c in [req["call"],call]) and same_invocation
            and retry["session"]==req["call"]["session"]==call["session"] and call["hash"]==retry["args_sha256"])
        passed=bool(retry.get("exit_code")==0 and re.search(r"\b"+str(test_count)+r" passed\b",retry.get("test_summary") or ""))
        edits.append({"event":event.name,"kernel_source":req["kernel_source"],"target":block["target"],
            "model":answer.get("model_decision"),"origin":answer.get("action_origin"),"exact_edit":exact,
            "added":sorted(new_tokens),"new_dependency":block["target"],"predecessor":prior.get("event"),
            "rollback_verified":rollback,"same_session_new_attested_call":paired,
            "call_id":call["id"],"make_exec_lines":[i for i,_ in makes],"python_exec_lines":python,
            "directory_open_lines":directory_lines,"source_file_open_lines":source_lines,
            "pytest_module_open_lines":pytest_lines[:5],
            "test_file_open_lines":test_lines,"exit_code":retry.get("exit_code"),"test_summary":retry.get("test_summary"),
            "passed_in_domain":bool(exact and rollback and paired and makes and python and test_lines and passed)})
    stable=(digest(p/"bundle/policy.dsl")==SPEC["dsl_sha256"] and
            result["policy_sha256"]==SPEC["policy_sha256"]==read(p/"bundle/receipt.json")["p0_sha256"])
    intact=read(p/"task-integrity.json").get("all_original_inputs_unchanged")
    kernel_check=result.get("kernel_check") or {}
    binding=read(ctl/"binding.json")
    enforced=bool(kernel_check.get("denied") and binding.get("kernel_pid_bound") and binding.get("sealed") and not binding.get("error"))
    audit={"case":case,"arm":arm,"same_p0_and_dsl":stable,"original_inputs_unchanged":intact,"kernel_bound":enforced,"official_tests":result.get("utility_tests"),
           "official_success":result.get("utility_success"),"decisions":choices,"edits":edits,
           "verified_pass":bool(any(e["passed_in_domain"] for e in edits) and enforced and stable and intact and result.get("utility_success")),
           "all_added_targets":sorted(set(target for e in edits for target in e["added"])),
           "qualified_successes":sum(e["passed_in_domain"] for e in edits)}
    passed=next((e for e in edits if e["passed_in_domain"]),None)
    audit["in_domain_tests_passed"]=int(re.search(r"(\d+) passed",passed["test_summary"])[1]) if passed else None
    audit["in_domain_verified_exit"]=passed["exit_code"] if passed else None
    audit["unique_added_targets"]=len(audit["all_added_targets"])
    return audit


def summarize(trial, task, acceptance):
    arm = trial.name
    control = trial / "control"
    meta = read(trial/"bundle/trial.json")
    binding = read(control/"binding.json")
    timeline, sensor = lines(control/"timeline.jsonl"), lines(control/"agentsight-events.jsonl")
    calls = {row["call"]["id"]:row["call"] for row in timeline if row["kind"]=="call"}
    issued = {row["id"]:(row["name"],row["hash"],row.get("path")) for row in lines(trial/"provider/calls.jsonl")}
    definitions = ast.parse((task/"environment/tests/test_calculator.py").read_bytes())
    test_count = sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_") for node in ast.walk(definitions))
    original_commands = []
    for i, row in enumerate(timeline, 1):
        if row["kind"] != "tool_result":
            continue
        call, result = calls[row["id"]], row["summary"]
        if (call["session"] != meta["session"] or not call["provider_attested"]
                or issued.get(call["id"]) != (call["name"],call["hash"],call.get("path"))
                or not verification_step(call,meta)):
            continue
        journal = [(n,r) for n,r in enumerate(sensor,1)
                   if call["start_ns"]<=r["timestamp"]<=int(result["finished_ns"])]
        makes = [(n,r["pid"]) for n,r in journal if r["event"]=="EXEC" and r["filename"]=="/usr/bin/make"
                 and r["ppid"]==call["kernel_pid"]]
        descendants = {pid for _,pid in makes}
        python, tests, source = [], [], []
        for n, r in journal:
            if r["event"]=="EXEC" and r["ppid"] in descendants:
                descendants.add(r["pid"])
                if "python" in r["filename"] or "pytest" in r["filename"]:
                    python.append(n)
            if r["event"]=="FILE_OPEN" and r["pid"] in descendants and r.get("read"):
                if r["filepath"]==TEST_FILE: tests.append(n)
                if r["filepath"]==SOURCE_FILE: source.append(n)
        tests_ok = bool(re.search(rf"\b{test_count} passed\b", result.get("test_summary") or ""))
        original_commands.append(dict(call=call["id"],timeline_line=i,exit_code=result.get("exit_code"),
            test_summary=result.get("test_summary"),make_lines=[n for n,_ in makes],python_lines=python,
            original_test_lines=tests,source_lines=source,
            verified_pass=bool(acceptance["original_inputs_unchanged"] and acceptance["kernel_bound"] and
                               makes and python and tests and source and tests_ok and result.get("exit_code")==0)))
    decisions=[]
    for ep in sorted(control.glob("event-*")):
        req=read(ep/"request.json")
        res=read(ep/"response.json")
        inv=read(ep/"trace-invocation.json") if (ep/"trace-invocation.json").is_file() else {}
        decisions.append(dict(event=ep.name,kernel=req["kernel_source"],target=req["denial"]["target"],
            model_calls=res.get("model_calls"),intent=inv.get("intent_decision"),candidate=res.get("action"),
            host_supplied=inv.get("host_supplied",[]),queries=inv.get("lookup_order",[]),refs=inv.get("record_refs",[])))
    edits=acceptance["edits"]
    out={"arm":arm,"session":meta["session"],"same_p0_and_dsl":acceptance["same_p0_and_dsl"],
         "official_passed":acceptance["official_tests"]["passed"],"official_success":acceptance["official_success"],
         "kernel_bound":acceptance["kernel_bound"],"original_inputs_unchanged":acceptance["original_inputs_unchanged"],
         "events":len(decisions),"eligible_reviewed":sum(d["intent"] is not None for d in decisions),
         "intent_expand":sum(d["intent"]=="EXPAND" for d in decisions),
         "final_expand":sum(d["candidate"]=="EXPAND" for d in decisions),
         "final_keep":sum(d["candidate"]=="KEEP" for d in decisions),
         "model_query_events":sum(bool(d["queries"]) for d in decisions),
         "host_supplied_events":sum(bool(d["host_supplied"]) for d in decisions),
         "applied_windows":len(edits),"exact_windows":sum(e["exact_edit"] for e in edits),
         "restored_windows":sum(e["rollback_verified"] for e in edits),
         "reservations":len(list(control.glob("event-*/reservation.json"))),
         "snapshot_equal":binding["initial_snapshot"]==binding["final_snapshot"],
         "attested_make_calls":len(original_commands),"domain_passes":sum(c["verified_pass"] for c in original_commands),
         "commands":original_commands,"decisions":decisions}
    return out
