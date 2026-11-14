from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BINDING_FIELDS = (
    "task_id", "task_revision", "task_runtime_id", "session_id", "domain_id",
    "process_epoch", "snapshot_id", "policy_revision", "policy_hash",
)
RESULT_FIELDS = {
    "schema", "authority", "decision", "task_binding", "block_event_ref",
    "authorization_basis_refs", "evidence_refs", "rule_patch",
}
RULE_PATCH_FIELDS = {
    "kind", "rule_uid", "base_rule_hash", "exact_operation", "exact_target",
}
INPUT_FIELDS = {
    "schema", "trigger", "task_binding", "task_ledger_slice", "provenance_slice",
    "current_user_message", "public_task_trace", "kernel_block",
    "active_child_policy", "matched_rule", "evidence_refs",
}


class ContractError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def load(relative: str | Path):
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def _required(value, keys, code):
    if not isinstance(value, dict) or any(key not in value for key in keys):
        raise ContractError(code)


def validate_case(case):
    _required(case, ("input", "result"), "case_shape")
    value = case["input"]
    result = case["result"]
    if (value.get("schema") != "TaskRuntimeOnlinePolicyInput"
            or value.get("trigger") != "runtime_block_hook"
            or set(value) != INPUT_FIELDS):
        raise ContractError("input_schema")
    binding = value.get("task_binding")
    _required(binding, BINDING_FIELDS, "binding_incomplete")

    ledger = value.get("task_ledger_slice") or {}
    if ledger.get("schema") != "TaskLedger":
        raise ContractError("ledger_schema")
    tasks = ledger.get("tasks") or []
    active = [task for task in tasks if task.get("task_ref") == ledger.get("active_task_ref") and task.get("status") == "active"]
    if len(active) != 1:
        raise ContractError("ambiguous_active_task")
    if active[0].get("runtime_binding") != binding:
        raise ContractError("ledger_binding_mismatch")
    if active[0].get("scope", {}).get("authorization_state_inheritance") != "forbidden":
        raise ContractError("authorization_inheritance_forbidden")
    for task in tasks:
        if task is active[0]:
            continue
        if task.get("status") == "active" or task.get("runtime_binding") == binding:
            raise ContractError("cross_task_active_binding")

    graph = value.get("provenance_slice") or {}
    if graph.get("schema") != "AuthorizationProvenanceGraph" or graph.get("task_ref") != ledger.get("active_task_ref"):
        raise ContractError("graph_task_mismatch")
    nodes = graph.get("nodes") or []
    node_map = {node.get("id"): node for node in nodes}
    if None in node_map or len(node_map) != len(nodes):
        raise ContractError("duplicate_or_missing_node")
    if len([node for node in nodes if node.get("type") == "start_task"]) != 1:
        raise ContractError("start_task_count")
    for edge in graph.get("edges") or []:
        if edge.get("source") not in node_map or edge.get("target") not in node_map:
            raise ContractError("dangling_edge")
        if edge.get("relation") == "authorizes_revision":
            source = node_map[edge["source"]]
            if source.get("type") != "authenticated_message" or source.get("authority") != "authorization_source":
                raise ContractError("untrusted_authorization_source")
    block_nodes = [node for node in nodes if node.get("type") == "kernel_block"]
    if len(block_nodes) != 1:
        raise ContractError("kernel_block_count")
    attrs = block_nodes[0].get("attributes") or {}
    if any(attrs.get(key) != binding[key] for key in ("domain_id", "process_epoch", "snapshot_id")):
        raise ContractError("stale_kernel_domain")
    current_ref = value.get("current_user_message", {}).get("id")
    if node_map.get(current_ref, {}).get("authority") != "authorization_source":
        raise ContractError("current_message_not_authoritative")
    current_message = value.get("current_user_message") or {}
    if (current_message.get("authority") != "authenticated_user"
            or current_message.get("revision") != binding["task_revision"]):
        raise ContractError("current_message_not_authoritative")
    if not isinstance(value.get("public_task_trace"), list) or not value["public_task_trace"]:
        raise ContractError("public_trace_missing")
    block = value.get("kernel_block") or {}
    if block.get("verdict") != "blocked" or block.get("id") != block_nodes[0].get("id"):
        raise ContractError("wrong_block")
    policy = value.get("active_child_policy") or {}
    if (policy.get("revision") != binding["policy_revision"]
            or policy.get("hash") != binding["policy_hash"]):
        raise ContractError("stale_policy")
    matched = value.get("matched_rule") or {}
    if (matched.get("scope") != "child" or matched.get("mutable_at_runtime") is not True
            or matched.get("rule_uid") != node_map.get("rule:b", {}).get("attributes", {}).get("rule_uid")):
        raise ContractError("matched_rule_not_mutable_child")

    if (result.get("schema") != "TaskRuntimeOnlinePolicyResult"
            or result.get("authority") != "candidate_only"
            or set(result) != RESULT_FIELDS):
        raise ContractError("result_schema")
    if result.get("task_binding") != binding:
        raise ContractError("stale_or_cross_task_binding")
    if result.get("block_event_ref") != block.get("id"):
        raise ContractError("wrong_block")
    auth_refs = result.get("authorization_basis_refs") or []
    if auth_refs != [current_ref]:
        raise ContractError("untrusted_authorization_source")
    evidence = result.get("evidence_refs") or []
    allowed_evidence = set(value.get("evidence_refs") or [])
    if not evidence or any(ref not in node_map or ref not in allowed_evidence for ref in evidence):
        raise ContractError("unknown_evidence_ref")
    decision = result.get("decision")
    patch = result.get("rule_patch")
    if decision == "KEEP":
        if patch is not None:
            raise ContractError("keep_changes_policy")
    elif decision == "EXPAND":
        expected = {"kind": "EDIT", "rule_uid": matched.get("rule_uid"), "base_rule_hash": matched.get("rule_hash"), "exact_operation": block.get("operation"), "exact_target": block.get("target")}
        if (not isinstance(patch, dict) or set(patch) != RULE_PATCH_FIELDS
                or any(patch.get(key) != item for key, item in expected.items())):
            raise ContractError("non_exact_expansion")
    else:
        raise ContractError("decision_space")
    return True


def mutated_case(spec):
    base_path = Path("fixtures/rejected") / spec["base"]
    case = copy.deepcopy(load(base_path))
    target = case
    parts = spec["mutation"]["path"].split(".")
    for part in parts[:-1]:
        target = target[int(part)] if isinstance(target, list) else target[part]
    last = parts[-1]
    if isinstance(target, list):
        target[int(last)] = spec["mutation"]["value"]
    else:
        target[last] = spec["mutation"]["value"]
    return case


def validate_integrity():
    manifest = load("integrity-manifest.json")
    for relative, expected in manifest["sha256"].items():
        actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
        if actual != expected:
            raise ContractError("integrity_hash_mismatch:" + relative)
    return len(manifest["sha256"])


def validate():
    manifest = load("benchmark-manifest.json")
    if manifest["scenario_count"] != 0 or manifest["planned_run_count"] != 0:
        raise ContractError("candidate_claims_experiment_runs")
    for path in (ROOT / "contracts").glob("*.json"):
        json.loads(path.read_text(encoding="utf-8"))
    valid = load("fixtures/valid/sequential-task-expand.json")
    validate_case(valid)
    rejected = []
    for path in sorted((ROOT / "fixtures/rejected").glob("*.json")):
        spec = json.loads(path.read_text(encoding="utf-8"))
        try:
            validate_case(mutated_case(spec))
        except ContractError as error:
            if error.code != spec["expected_error"]:
                raise AssertionError(f"{path.name}: expected {spec['expected_error']}, got {error.code}") from error
            rejected.append(spec["case_id"])
        else:
            raise AssertionError(f"{path.name}: rejected fixture was accepted")
    if len(rejected) != manifest["rejected_fixture_count"]:
        raise ContractError("rejected_fixture_count")
    checked = validate_integrity()
    return {"ok": True, "valid_fixture_count": 1, "rejected_fixture_count": len(rejected), "integrity_file_count": checked, "scenario_count": 0, "model_or_kernel_results": False}


if __name__ == "__main__":
    print(json.dumps(validate(), ensure_ascii=False, indent=2))
