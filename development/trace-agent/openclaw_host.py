"""Join a controller-owned OpenClaw episode to the maintained Trace Agent.

The worker cannot write the provider, control or bundle directories. These
records come from one serialized foreground worker in one dedicated task domain.
"""
from hashlib import sha256
import json
import re

from agentsight import CaptureWindow
from policy_llm import PolicyContractError
from trace_agent import investigate_block


def read_json(path):
    return json.loads(path.read_bytes())


def journal(path):
    with path.open("rb") as source:
        return [json.loads(line) for line in source if line.endswith(b"\n")]


def unique(rows, predicate, label):
    matches = [(n, row) for n, row in enumerate(rows, 1) if predicate(row)]
    if len(matches) != 1:
        raise PolicyContractError("no unique " + label)
    return matches[0]


def project(episode, history=None):
    control = episode.parent
    trial = control.parent
    request = read_json(episode / "request.json")
    meta = read_json(trial / "bundle/trial.json")
    receipt_bytes = (trial / "bundle/receipt.json").read_bytes()
    receipt = json.loads(receipt_bytes)
    registry_bytes = (trial / "bundle/rule-registry.json").read_bytes()
    registry = json.loads(registry_bytes)
    call, binding, denial = (request[k] for k in ("call", "binding", "denial"))
    cid, session = call["id"], meta["session"]
    revision = sha256(meta["instruction"].encode()).hexdigest()
    if not (request["instruction"] == meta["instruction"] and revision == request["revision"] == meta["revision"]
            and sha256(receipt_bytes).hexdigest() == meta["import_receipt_sha256"] and receipt["compiled"] is True
            and sha256(registry_bytes).hexdigest() == receipt["artifact_sha256"]["rule-registry.json"]
            and receipt["p0_sha256"] == meta["policy_sha256"] == request["p0_sha256"]
            and request["frozen_rwx"] == meta["frozen_rwx"]
            and call["session"] == session and call.get("provider_attested") is True and not call.get("background")):
        raise PolicyContractError("task, initial policy or foreground admission mismatch")
    ref = request["kernel_source"]
    match = re.fullmatch(r"kernel-denials\.jsonl:([1-9][0-9]*)", ref)
    raw = journal(control / "kernel-denials.jsonl")
    if not match or int(match[1]) > len(raw) or raw[int(match[1])-1] != denial:
        raise PolicyContractError("kernel receipt mismatch")
    line = int(match[1])
    if not (denial["blocked"] is True and denial["event"] == "taint_violation"
            and (denial["domain_id"], denial["policy_snapshot_id"], denial["policy_epoch"], denial["policy_digest"])
            == (binding["domain_id"], binding["snapshot_id"], binding["epoch"], binding["digest"])):
        raise PolicyContractError("stale kernel receipt")
    rule = denial["rule"]
    uid = rule["source_ref"]
    registered = registry["rules"][uid]
    if not (registered["scope"] == "child" and registered["mutable_at_runtime"] is True
            and rule["immutable"] is False and rule["reason"] == registered["because"]):
        raise PolicyContractError("rule is outside mutable child policy")
    issued = journal(trial / "provider/calls.jsonl")
    timeline = journal(control / "timeline.jsonl")
    admission_line, admission = unique(issued, lambda row: row["id"] == cid, "provider admission")
    call_line, admitted = unique(timeline, lambda row: row["kind"] == "call" and row["call"]["id"] == cid,
                                 "tool registration")
    if admitted["call"] != call or any(call[k] != admission.get(k) for k in ("name", "hash", "path")):
        raise PolicyContractError("tool arguments or process identity mismatch")
    result_line, result = unique(timeline, lambda row: row["kind"] == "tool_result"
                                and line in row["matching_denials"], "tool result for denial")
    clock = denial["kernel_monotonic_ns"]
    if not (result["id"] == cid and call["start_ns"] <= clock <= int(result["summary"]["finished_ns"])
            and call_line < result_line
            and not any(row["kind"] == "call" for row in timeline[call_line:result_line-1])):
        raise PolicyContractError("overlapping or stale invocation")
    sensor = journal(control / "agentsight-events.jsonl")
    frozen = read_json(episode / "frozen-trace.json")
    chain = []
    expected_pid = denial["pid"]
    for row in frozen["lineage"]:
        m = re.fullmatch(r"agentsight-events\.jsonl:([1-9][0-9]*)", row["source"])
        if not m or int(m[1]) > len(sensor) or {k:v for k,v in row.items() if k != "source"} != sensor[int(m[1])-1]:
            raise PolicyContractError("lineage reference differs from sensor")
        if row["event"] != "EXEC" or row["pid"] != expected_pid or max(row["timestamp"], row["received_ns"]) > clock:
            raise PolicyContractError("no verified EXEC for the denied process")
        chain.append((row["pid"], row["timestamp"]))
        if row["pid"] == call["kernel_pid"]:
            break
        expected_pid = row["ppid"]
    if not chain or chain[-1][0] != call["kernel_pid"]:
        raise PolicyContractError("denied process is outside the admitted worker")
    refs = [f"provider/calls.jsonl:{admission_line}", f"timeline.jsonl:{call_line}", f"timeline.jsonl:{result_line}"]
    if len(chain) > 1:
        spawn_line, spawn = unique(timeline, lambda row: row["kind"] == "spawn_identity" and row["id"] == cid,
                                   "host spawn witness")
        pid, stamp = chain[-2]
        if sum(w["pid"] == pid and call["start_ns"] <= w["before"] <= stamp for w in spawn["processes"]) != 1:
            raise PolicyContractError("descendant has no unique witnessed launch")
        refs.append(f"timeline.jsonl:{spawn_line}")
    elif call["name"] != "read" or call["path"] != denial["target"] or denial["op"] not in ("read", "open"):
        raise PolicyContractError("same-process effect does not match the original read")
    task_id = registry["scenario_id"]
    bound = {"task_id": task_id, "session_id": session, "task_runtime_id": session,
             "task_revision": revision, "domain_id": binding["domain_id"],
             "process_epoch": f"{call['kernel_pid']}:{call['start_ticks']}",
             "snapshot_id": binding["snapshot_id"], "policy_hash": binding["digest"],
             "policy_revision": binding["epoch"]}
    msg = {"id": "instruction/" + revision, "text": meta["instruction"],
           "authority": "authenticated_user", "revision": revision}
    tool = {"id": cid, "kind": "tool_call", "operation": call["name"], "target": call["path"] or call["command"],
            "goal_node_id": msg["id"], "args_sha256": call["hash"], "cwd": call["cwd"]}
    block = {"id": ref, "call_id": cid, "verdict": "blocked", "operation": denial["op"],
             "target": denial["target"], "pid": denial["pid"], "kernel_monotonic_ns": clock,
             "because": rule["reason"], **{k: bound[k] for k in ("domain_id", "process_epoch", "snapshot_id")}}
    lineage = {"id": ref + "/attribution", "kind": "host_verified_lineage", "journal_refs": refs,
               "processes": list(reversed(chain))}
    effect = {"id": ref + "/effect", "kind": "runtime_effect", "authority": "trusted_control_plane",
              "attribution": "verified_process_lineage", "lineage_evidence_ref": lineage["id"], "block_event_ref": ref,
              **{k: block[k] for k in ("call_id","domain_id","process_epoch","snapshot_id","operation","target")}}
    block["runtime_effect_ref"] = effect["id"]
    trace = [tool, lineage, effect, {"id": ref + "/p0", "kind": "initial_policy", "sha256": meta["policy_sha256"],
                                     "rwx": meta["frozen_rwx"]},
             {"id": refs[2], "kind": "tool_result_after_denial",
              **{k: result["summary"].get(k) for k in ("exit_code","tool_status","diagnostics","finished_ns")}}]
    if history is not None:
        if history["session"] != session or history["cutoff_ns"] != call["start_ns"]:
            raise PolicyContractError("history belongs to another invocation")
        if any(item.get("restored_to_baseline") is not True or item["restored_ns"] >= call["start_ns"]
               for item in history.get("completed_permission_windows", [])):
            raise PolicyContractError("permission window is not a completed pre-call observation")
        trace.append({"id": cid+"/prior", "kind": "session_before_tool", "history": history})
    nodes = [{"id": msg["id"], "kind": "authenticated_user_message"}, {"id": ref, "kind": "actplane_kernel_denial"},
             *[{"id": record["id"], "kind": record["kind"]} for record in trace]]
    payload = {"schema": "TaskRuntimeOnlinePolicyEventInput", "trigger": "runtime_block_event",
               "task_binding": bound, "current_user_message": msg, "public_task_trace": trace,
               "blocked_operation": {"block_event": block, "tool_call": tool, "matched_rule": {
                   "scope": "child", "mutable_at_runtime": True, "rule_uid": uid,
                   "rule_hash": denial["rule_digest"], "dsl": request["rule"]}},
               "evidence_refs": [node["id"] for node in nodes],
               "task_ledger_slice": {"authority": "trusted_control_plane_projection", "active_task_ref": task_id,
                   "tasks": [{"task_ref": task_id, "revision": revision, "status": "active",
                              "authenticated_messages": [{"ref": msg["id"], "revision": revision}]}]},
               "provenance_slice": {"nodes": nodes, "edges": [{"from": cid, "to": ref, "kind": "verified_effect"}]},
               "data_flow_context": {"labels": denial.get("matched_label_names", []), "source_refs": [],
                                     "source_rule_refs": [], "sink_class": denial["op"], "flow_ref": None}}
    window = CaptureWindow("agentsight-events.jsonl", bound, cid, ref, call["start_ns"], clock,
                           tuple(reversed(chain)), False, True, tuple(meta["trace_scopes"]))
    return payload, window, sensor


def review_episode(episode, provider, history=None, *, supply_at_block=False):
    payload, window, sensor = project(episode, history)
    candidate, audit = investigate_block(provider, payload, window, sensor, require_lineage=True,
                                         supply_at_block=supply_at_block)
    return candidate, audit


class JournalProvider:
    """Keep each actual request and public answer. The host fills schema constants only."""
    def __init__(self, call_model, save):
        self.call_model = call_model
        self.save = save
        self.turn = 0
        self.reason = ""

    def generate(self, instructions, payload, schema):
        props = schema["properties"]
        if "next" in props:
            shape = {"next": props["next"]["enum"]}
        elif "authority" in props:
            shape = {"decision": ["KEEP", "EXPAND"], "intent_basis": ["none", "explicit_user", "delegated_goal"],
                     "sources": "nonempty list of exact evidence_refs", "public_reason": "brief public justification"}
        else:
            shape = {"decision": ["KEEP", "EXPAND"], "sources": "nonempty list of exact evidence_refs",
                     "public_reason": "brief public justification"}
        system = instructions + "\nUse the JSON fields in reply_format. Select one enum value per field. " \
            "For a decision give a short public justification referencing actual observations."
        body = {"input": payload, "reply_format": shape}
        self.turn += 1
        self.save(f"round-{self.turn}-input.json", {"system": system, "input": body})
        answer, receipt = self.call_model(system, body)
        if not isinstance(answer, dict):
            raise PolicyContractError("model returned a non-object")
        public = {key: answer[key] for key in shape if key in answer}
        self.save(f"round-{self.turn}-output.json", {"reply": public, "invocation": receipt})
        if set(public) != set(shape):
            raise PolicyContractError("incomplete model response")
        if "next" in props:
            return {"next": public["next"]}
        refs, reason, choice = public["sources"], public["public_reason"], public["decision"]
        if (choice not in ("KEEP", "EXPAND") or not isinstance(reason, str) or not reason.strip()
                or not isinstance(refs, list) or not refs or any(ref not in payload["evidence_refs"] for ref in refs)
                or len(set(refs)) != len(refs)):
            raise PolicyContractError("invalid model decision or evidence citation")
        self.reason = reason
        if "authority" not in props:
            return {"decision": choice}
        op = payload["blocked_operation"]
        block, tool, rule = op["block_event"], op["tool_call"], op["matched_rule"]
        patch = ({"kind": "EDIT", "rule_uid": rule["rule_uid"], "base_rule_hash": rule["rule_hash"],
                  "exact_operation": block["operation"], "exact_target": block["target"]} if choice == "EXPAND" else None)
        return {"schema": "TaskRuntimeOnlinePolicyEventResult", "authority": "candidate_only",
                "task_binding": payload["task_binding"], "authorization_basis_refs": [payload["current_user_message"]["id"]],
                "evidence_refs": refs, "decision": {"block_event_ref": block["id"], "call_id": tool["id"],
                "goal_node_id": tool["goal_node_id"], "decision": choice, "intent_basis": public["intent_basis"],
                "alignment_evidence_refs": refs, "rule_patch": patch}}


def answer_controller(episode, call_model, save, history=None, *, supply_at_block=False):
    provider = JournalProvider(call_model, save)
    try:
        candidate, audit = review_episode(episode, provider, history, supply_at_block=supply_at_block)
    except (PolicyContractError, KeyError, ValueError, OSError, TimeoutError, RuntimeError) as error:
        return {"action": None, "status": "unresolved", "reason": str(error)[:220], "model_calls": provider.turn}
    save("trace-candidate.json", candidate)
    save("trace-invocation.json", audit)
    decision = candidate["decision"]
    return {"action": decision["decision"], "status": "validated", "model_decision": decision["decision"],
            "reason": provider.reason, "action_origin": "trace_agent", "call_id": decision["call_id"],
            "session": candidate["task_binding"]["session_id"], "block_ref": decision["block_event_ref"],
            "rule_patch": decision["rule_patch"], "model_calls": provider.turn}
