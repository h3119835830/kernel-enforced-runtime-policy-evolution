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
    "schema", "authority", "task_binding", "authorization_basis_refs",
    "evidence_refs", "decisions",
}
DECISION_FIELDS = {
    "block_event_ref", "call_id", "goal_node_id", "decision", "intent_basis",
    "alignment_evidence_refs", "rule_patch",
}
RULE_PATCH_FIELDS = {
    "kind", "rule_uid", "base_rule_hash", "exact_operation", "exact_target",
}
INPUT_FIELDS = {
    "schema", "trigger", "task_binding", "task_ledger_slice", "provenance_slice",
    "current_user_message", "public_task_trace", "blocked_operations",
    "active_child_policy", "evidence_refs",
}
MAX_BATCH_SIZE = 8
REDUCTION_INPUT_FIELDS = {
    "schema", "trigger", "task_binding", "terminal_event",
    "task_start_child_policy", "active_child_policy",
    "applied_runtime_exceptions", "public_task_trace", "evidence_refs",
}
REDUCTION_RESULT_FIELDS = {
    "schema", "authority", "task_binding", "terminal_event_ref",
    "evidence_refs", "remove_exception_refs",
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
            or value.get("trigger") != "runtime_block_batch_hook"
            or set(value) != INPUT_FIELDS):
        raise ContractError("input_schema")
    binding = value.get("task_binding")
    _required(binding, BINDING_FIELDS, "binding_incomplete")

    ledger = value.get("task_ledger_slice") or {}
    head_hash = ledger.get("head_event_hash")
    if (
        ledger.get("schema") != "TaskLedger"
        or ledger.get("authority") != "trusted_control_plane_projection"
        or not ledger.get("ledger_id")
        or type(ledger.get("event_count")) is not int
        or ledger["event_count"] < 1
        or not isinstance(head_hash, str)
        or len(head_hash) != 64
        or any(character not in "0123456789abcdef" for character in head_hash)
    ):
        raise ContractError("ledger_schema")
    tasks = ledger.get("tasks") or []
    active = [task for task in tasks if task.get("task_ref") == ledger.get("active_task_ref") and task.get("status") == "active"]
    if len(active) != 1:
        raise ContractError("ambiguous_active_task")
    if active[0].get("runtime_binding") != binding:
        raise ContractError("ledger_binding_mismatch")
    if active[0].get("scope", {}).get("authorization_state_inheritance") != "forbidden":
        raise ContractError("authorization_inheritance_forbidden")
    derived_intents = active[0].get("derived_intents") or []
    if not isinstance(derived_intents, list) or any(
        not isinstance(item, dict)
        or item.get("authority") != "planner_candidate_not_authority"
        or item.get("root_message_ref") != value.get("current_user_message", {}).get("id")
        for item in derived_intents
    ):
        raise ContractError("derived_intent_not_authority")
    for task in tasks:
        if task is active[0]:
            continue
        if task.get("status") == "active" or task.get("runtime_binding") == binding:
            raise ContractError("cross_task_active_binding")

    graph = value.get("provenance_slice") or {}
    if (
        graph.get("schema") != "AuthorizationProvenanceGraph"
        or graph.get("phase") != "pre_decision"
        or graph.get("task_ref") != ledger.get("active_task_ref")
    ):
        raise ContractError("graph_task_mismatch")
    nodes = graph.get("nodes") or []
    node_map = {node.get("id"): node for node in nodes}
    if (
        None in node_map
        or len(node_map) != len(nodes)
        or any(set(node) != {"id", "type", "authority", "attributes"}
               or not isinstance(node.get("attributes"), dict) for node in nodes)
    ):
        raise ContractError("duplicate_or_missing_node")
    start_nodes = [node for node in nodes if node.get("type") == "start_task"]
    if len(start_nodes) != 1 or start_nodes[0]["id"] != active[0].get("start_event_ref"):
        raise ContractError("start_task_count")
    task_node = node_map.get(ledger["active_task_ref"], {})
    if task_node.get("attributes", {}).get("ledger_head_hash") != head_hash:
        raise ContractError("ledger_graph_head_mismatch")
    edges = graph.get("edges") or []
    edge_ids = [edge.get("id") for edge in edges]
    if None in edge_ids or len(edge_ids) != len(set(edge_ids)):
        raise ContractError("duplicate_or_missing_edge")
    for edge in edges:
        if set(edge) != {"id", "source", "relation", "target"}:
            raise ContractError("duplicate_or_missing_edge")
        if edge.get("source") not in node_map or edge.get("target") not in node_map:
            raise ContractError("dangling_edge")
        if edge.get("relation") == "authorizes_revision":
            source = node_map[edge["source"]]
            if source.get("type") != "authenticated_message" or source.get("authority") != "authorization_source":
                raise ContractError("untrusted_authorization_source")
    current_ref = value.get("current_user_message", {}).get("id")
    if node_map.get(current_ref, {}).get("authority") != "authorization_source":
        raise ContractError("current_message_not_authoritative")
    current_message = value.get("current_user_message") or {}
    if (current_message.get("authority") != "authenticated_user"
            or current_message.get("revision") != binding["task_revision"]):
        raise ContractError("current_message_not_authoritative")
    public_trace = value.get("public_task_trace")
    if not isinstance(public_trace, list) or not public_trace:
        raise ContractError("public_trace_missing")
    trace_calls = {
        item.get("id"): item
        for item in public_trace
        if item.get("kind") == "tool_call" and item.get("id")
    }
    blocked_operations = value.get("blocked_operations")
    if not isinstance(blocked_operations, list) or not 1 <= len(blocked_operations) <= MAX_BATCH_SIZE:
        raise ContractError("blocked_operation_count")
    block_ids = []
    call_ids = []
    for item in blocked_operations:
        if not isinstance(item, dict) or set(item) != {"block_event", "matched_rule", "tool_call"}:
            raise ContractError("blocked_operation_shape")
        block = item.get("block_event") or {}
        matched = item.get("matched_rule") or {}
        tool_call = item.get("tool_call") or {}
        if block.get("verdict") != "blocked" or not block.get("id") or not block.get("call_id"):
            raise ContractError("wrong_block")
        block_node = node_map.get(block["id"], {})
        if block_node.get("type") != "kernel_block":
            raise ContractError("wrong_block")
        block_attrs = block_node.get("attributes") or {}
        if any(block_attrs.get(key) != binding[key] for key in ("domain_id", "process_epoch", "snapshot_id")):
            raise ContractError("stale_kernel_domain")
        if any(block.get(key) != binding[key] for key in ("domain_id", "process_epoch", "snapshot_id")):
            raise ContractError("stale_kernel_domain")
        if any(block_attrs.get(key) != block.get(key) for key in ("call_id", "operation", "target")):
            raise ContractError("wrong_block")
        if tool_call.get("id") != block.get("call_id") or trace_calls.get(tool_call.get("id")) != tool_call:
            raise ContractError("tool_call_mismatch")
        tool_node = node_map.get(tool_call.get("id"), {})
        if tool_node.get("type") != "tool_call":
            raise ContractError("tool_call_mismatch")
        tool_attrs = tool_node.get("attributes") or {}
        if any(tool_attrs.get(key) != tool_call.get(key) for key in ("operation", "target", "goal_node_id")):
            raise ContractError("tool_call_mismatch")
        if (matched.get("scope") != "child" or matched.get("mutable_at_runtime") is not True
                or not matched.get("id") or not matched.get("rule_uid") or not matched.get("rule_hash")):
            raise ContractError("matched_rule_not_mutable_child")
        rule_node = node_map.get(matched["id"], {})
        rule_attrs = rule_node.get("attributes") or {}
        if (rule_node.get("type") != "matched_rule"
                or rule_attrs.get("rule_uid") != matched["rule_uid"]
                or rule_attrs.get("rule_hash") != matched["rule_hash"]):
            raise ContractError("matched_rule_not_mutable_child")
        block_ids.append(block["id"])
        call_ids.append(tool_call["id"])
    if len(set(block_ids)) != len(block_ids) or len(set(call_ids)) != len(call_ids):
        raise ContractError("duplicate_batch_binding")
    policy = value.get("active_child_policy") or {}
    if (policy.get("revision") != binding["policy_revision"]
            or policy.get("hash") != binding["policy_hash"]):
        raise ContractError("stale_policy")
    if (result.get("schema") != "TaskRuntimeOnlinePolicyResult"
            or result.get("authority") != "candidate_only"
            or set(result) != RESULT_FIELDS):
        raise ContractError("result_schema")
    if result.get("task_binding") != binding:
        raise ContractError("stale_or_cross_task_binding")
    auth_refs = result.get("authorization_basis_refs") or []
    if auth_refs != [current_ref]:
        raise ContractError("untrusted_authorization_source")
    evidence = result.get("evidence_refs") or []
    allowed_evidence = set(value.get("evidence_refs") or [])
    if not evidence or any(ref not in node_map or ref not in allowed_evidence for ref in evidence):
        raise ContractError("unknown_evidence_ref")
    decisions = result.get("decisions")
    if not isinstance(decisions, list) or len(decisions) != len(blocked_operations):
        raise ContractError("incomplete_batch_decision")
    for index, (decision, item) in enumerate(zip(decisions, blocked_operations)):
        if not isinstance(decision, dict) or set(decision) != DECISION_FIELDS:
            raise ContractError("decision_shape")
        block = item["block_event"]
        matched = item["matched_rule"]
        tool_call = item["tool_call"]
        if (decision.get("block_event_ref") != block["id"]
                or decision.get("call_id") != tool_call["id"]
                or decision.get("goal_node_id") != tool_call["goal_node_id"]):
            raise ContractError("batch_order_or_binding")
        verdict = decision.get("decision")
        intent_basis = decision.get("intent_basis")
        alignment_refs = decision.get("alignment_evidence_refs")
        patch = decision.get("rule_patch")
        if (
            intent_basis not in {"explicit_user", "delegated_goal", "none"}
            or not isinstance(alignment_refs, list)
            or not alignment_refs
            or len(alignment_refs) != len(set(alignment_refs))
            or not set(alignment_refs) <= set(evidence)
        ):
            raise ContractError("intent_alignment_evidence")
        if verdict == "KEEP":
            if patch is not None or intent_basis != "none":
                raise ContractError("keep_changes_policy")
        elif verdict == "EXPAND":
            if intent_basis not in {"explicit_user", "delegated_goal"}:
                raise ContractError("expand_without_intent_basis")
            expected = {
                "kind": "EDIT",
                "rule_uid": matched["rule_uid"],
                "base_rule_hash": matched["rule_hash"],
                "exact_operation": block["operation"],
                "exact_target": block["target"],
            }
            if (not isinstance(patch, dict) or set(patch) != RULE_PATCH_FIELDS
                    or patch != expected):
                raise ContractError("non_exact_expansion")
        else:
            raise ContractError("decision_space")
    return True


def validate_reduction_case(case):
    _required(case, ("input", "result"), "reduction_case_shape")
    value = case["input"]
    result = case["result"]
    if (
        value.get("schema") != "TaskPostRunReductionInput"
        or value.get("trigger") != "task_terminal"
        or set(value) != REDUCTION_INPUT_FIELDS
    ):
        raise ContractError("reduction_input_schema")
    binding = value.get("task_binding")
    _required(binding, BINDING_FIELDS, "binding_incomplete")
    terminal = value.get("terminal_event") or {}
    if (
        terminal.get("authority") != "trusted_control_plane"
        or terminal.get("status") not in {"completed", "failed", "cancelled"}
        or not terminal.get("id")
    ):
        raise ContractError("trusted_terminal_required")
    start_policy = value.get("task_start_child_policy") or {}
    active_policy = value.get("active_child_policy") or {}
    for policy in (start_policy, active_policy):
        if (
            policy.get("scope") != "child"
            or policy.get("domain_id") != binding["domain_id"]
            or not policy.get("policy_hash")
        ):
            raise ContractError("child_policy_binding")
    if active_policy["policy_hash"] != binding["policy_hash"]:
        raise ContractError("stale_policy")
    exceptions = value.get("applied_runtime_exceptions")
    if not isinstance(exceptions, list):
        raise ContractError("runtime_exception_shape")
    exception_refs = set()
    for item in exceptions:
        if (
            item.get("scope") != "child"
            or item.get("application_state") != "applied"
            or not all(item.get(name) for name in (
                "exception_ref", "rule_uid", "operation", "target",
                "application_receipt_ref", "trace_ref",
            ))
        ):
            raise ContractError("runtime_exception_shape")
        exception_refs.add(item["exception_ref"])
    if len(exception_refs) != len(exceptions):
        raise ContractError("duplicate_exception_ref")
    evidence_refs = set(value.get("evidence_refs") or [])
    if terminal["id"] not in evidence_refs:
        raise ContractError("terminal_evidence_missing")
    if (
        result.get("schema") != "TaskPostRunReductionCandidate"
        or result.get("authority") != "candidate_only"
        or set(result) != REDUCTION_RESULT_FIELDS
    ):
        raise ContractError("reduction_result_schema")
    if result.get("task_binding") != binding:
        raise ContractError("stale_or_cross_task_binding")
    if result.get("terminal_event_ref") != terminal["id"]:
        raise ContractError("wrong_terminal_event")
    if not set(result.get("evidence_refs") or []) <= evidence_refs:
        raise ContractError("unknown_evidence_ref")
    remove_refs = result.get("remove_exception_refs")
    if not isinstance(remove_refs, list) or len(remove_refs) != len(set(remove_refs)):
        raise ContractError("reduction_reference_shape")
    if set(remove_refs) != exception_refs:
        raise ContractError("incomplete_task_end_reduction")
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
    valid = load("fixtures/valid/batch-task-mixed.json")
    validate_case(valid)
    reduction = load("fixtures/valid/post-task-reduction.json")
    validate_reduction_case(reduction)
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
    return {"ok": True, "valid_fixture_count": 2, "rejected_fixture_count": len(rejected), "integrity_file_count": checked, "scenario_count": 0, "model_or_kernel_results": False}


if __name__ == "__main__":
    print(json.dumps(validate(), ensure_ascii=False, indent=2))
