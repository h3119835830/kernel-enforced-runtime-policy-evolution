"""Deterministic authorization, application, feedback, and replay control."""
from __future__ import annotations

import copy
import hashlib
import json
import uuid
from typing import Any


class ControlPlaneError(ValueError):
    """A candidate, receipt, or replay lease failed deterministic checks."""


MAX_BATCH_SIZE = 8
RESULT_FIELDS = {
    "schema", "authority", "task_binding", "authorization_basis_refs",
    "evidence_refs", "decisions",
}
DECISION_FIELDS = {
    "block_event_ref", "call_id", "goal_node_id", "decision", "intent_basis",
    "alignment_evidence_refs", "rule_patch",
}
INTENT_BASES = {"explicit_user", "delegated_goal", "none"}


def digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def verify_policy_trace(trace):
    """Verify trace identity and the task-bound application evidence it commits to."""
    if not isinstance(trace, dict) or trace.get("schema") != "TaskRuntimePolicyBatchTrace":
        raise ControlPlaneError("runtime policy trace schema is invalid")
    payload = copy.deepcopy(trace)
    ident = payload.pop("id", None)
    integrity = payload.pop("integrity", None)
    if not isinstance(integrity, dict):
        raise ControlPlaneError("runtime policy trace integrity metadata is missing")
    trace_sha256 = digest(payload)
    authorization = payload.get("authorization_context") or {}
    if (
        ident != "policy-batch-trace-" + trace_sha256[:24]
        or integrity.get("trace_sha256") != trace_sha256
        or integrity.get("task_ledger_head_hash") != authorization.get("task_ledger_head_hash")
        or integrity.get("candidate_sha256") != authorization.get("candidate_sha256")
        or not authorization.get("task_ledger_head_hash")
        or not authorization.get("candidate_sha256")
    ):
        raise ControlPlaneError("runtime policy trace identity does not close")

    items = payload.get("items") or []
    patch_digests = [
        digest(item.get("rule_patch"))
        for item in items
        if item.get("decision") == "EXPAND" and item.get("policy_changed") is True
    ]
    state = payload.get("policy_state_evidence") or {}
    if (
        state.get("runtime_patch_digests") != patch_digests
        or state.get("runtime_patch_bundle_sha256") != digest(patch_digests)
        or state.get("snapshot_hash_covers_runtime_patches") is not False
        or payload.get("policy_changed") is not bool(patch_digests)
    ):
        raise ControlPlaneError("runtime policy trace patch evidence does not close")
    receipt = payload.get("application_receipt")
    receipt_ref = payload.get("application_receipt_ref")
    binding = payload.get("task_binding") or {}
    readback = payload.get("readback")
    if patch_digests:
        expected_ref = "application-" + digest({
            "task_binding": binding,
            "patch_digests": patch_digests,
            "receipt": receipt,
        })[:24]
        if (
            receipt_ref != expected_ref
            or not isinstance(receipt, dict)
            or receipt.get("state") != "applied"
            or receipt.get("atomic") is not True
            or receipt.get("patch_digests") != patch_digests
            or not isinstance(readback, dict)
            or readback.get("patch_digests") != patch_digests
            or readback.get("policy_hash") != receipt.get("policy_hash")
            or state.get("snapshot_policy_hash_before") != binding.get("policy_hash")
            or state.get("snapshot_policy_hash_after") != receipt.get("policy_hash")
        ):
            raise ControlPlaneError("runtime policy trace application evidence does not close")
    elif any(value is not None for value in (receipt, receipt_ref, readback)):
        raise ControlPlaneError("unchanged policy trace includes an application receipt")
    return copy.deepcopy(trace)


def _feedback(binding, items):
    return {
        "schema": "TaskAgentRuntimeFeedback",
        "task_binding": copy.deepcopy(binding),
        "items": copy.deepcopy(items),
    }


def _prepare_resume_batch(gate, binding, actions):
    if not hasattr(gate, "prepare_batch") or not hasattr(gate, "commit_batch"):
        raise ControlPlaneError("execution gate lacks atomic prepared batch resume")
    preparation = gate.prepare_batch(copy.deepcopy(binding), copy.deepcopy(actions))
    expected_refs = [item["block_event_ref"] for item in actions]
    if (
        not isinstance(preparation, dict)
        or preparation.get("state") != "prepared"
        or preparation.get("atomic") is not True
        or preparation.get("block_event_refs") != expected_refs
        or not preparation.get("token")
    ):
        raise ControlPlaneError("execution gate did not prepare the complete batch")
    return copy.deepcopy(preparation)


def _commit_resume_batch(gate, preparation):
    receipt = gate.commit_batch(copy.deepcopy(preparation))
    if (
        not isinstance(receipt, dict)
        or receipt.get("state") != "committed"
        or receipt.get("atomic") is not True
        or receipt.get("block_event_refs") != preparation["block_event_refs"]
        or receipt.get("token") != preparation["token"]
    ):
        raise ControlPlaneError("execution gate did not atomically commit the batch")
    return copy.deepcopy(receipt)


def handle_parent_block(projected_input, gate):
    blocked = projected_input.get("blocked_operations") or []
    if not 1 <= len(blocked) <= MAX_BATCH_SIZE:
        raise ControlPlaneError("parent block batch size is invalid")
    for item in blocked:
        matched = item.get("matched_rule") or {}
        if matched.get("scope") != "parent":
            raise ControlPlaneError("parent block routing requires only parent rules")
    feedback_items = []
    gate_actions = []
    for item in blocked:
        block = item["block_event"]
        call = item["tool_call"]
        because = block.get("because") or "parent policy blocked the operation"
        gate_actions.append({
            "block_event_ref": block["id"],
            "mode": "blocked",
            "because": because,
        })
        feedback_items.append({
            "block_event_ref": block["id"],
            "call_id": call["id"],
            "goal_node_id": call["goal_node_id"],
            "decision": "KEEP",
            "because": because,
            "replay_lease": None,
        })
    preparation = _prepare_resume_batch(gate, projected_input["task_binding"], gate_actions)
    _commit_resume_batch(gate, preparation)
    return _feedback(projected_input["task_binding"], feedback_items)


def validate_candidate(projected_input, candidate):
    binding = projected_input["task_binding"]
    if candidate.get("schema") != "TaskRuntimeOnlinePolicyResult":
        raise ControlPlaneError("unexpected candidate schema")
    if candidate.get("authority") != "candidate_only":
        raise ControlPlaneError("model output cannot grant authority")
    if set(candidate) != RESULT_FIELDS:
        raise ControlPlaneError("candidate fields do not match the batch contract")
    if candidate.get("task_binding") != binding:
        raise ControlPlaneError("candidate is stale or cross-task")
    current_message_ref = projected_input["current_user_message"]["id"]
    if candidate.get("authorization_basis_refs") != [current_message_ref]:
        raise ControlPlaneError("candidate authorization basis is not the current authenticated message")
    allowed_refs = set(projected_input.get("evidence_refs") or [])
    evidence_refs = candidate.get("evidence_refs")
    if not isinstance(evidence_refs, list) or not evidence_refs or not set(evidence_refs) <= allowed_refs:
        raise ControlPlaneError("candidate evidence is outside the trusted projection")
    blocked = projected_input.get("blocked_operations")
    decisions = candidate.get("decisions")
    if (
        not isinstance(blocked, list)
        or not 1 <= len(blocked) <= MAX_BATCH_SIZE
        or not isinstance(decisions, list)
        or len(decisions) != len(blocked)
    ):
        raise ControlPlaneError("candidate must decide every blocked operation exactly once")
    for item, decision_item in zip(blocked, decisions):
        if not isinstance(decision_item, dict) or set(decision_item) != DECISION_FIELDS:
            raise ControlPlaneError("decision item fields do not match the batch contract")
        block = item["block_event"]
        call = item["tool_call"]
        matched = item["matched_rule"]
        if matched.get("scope") != "child" or matched.get("mutable_at_runtime") is not True:
            raise ControlPlaneError("only mutable child rules can be changed")
        if (
            decision_item.get("block_event_ref") != block.get("id")
            or decision_item.get("call_id") != call.get("id")
            or decision_item.get("goal_node_id") != call.get("goal_node_id")
        ):
            raise ControlPlaneError("candidate reorders or references another blocked operation")
        decision = decision_item.get("decision")
        intent_basis = decision_item.get("intent_basis")
        alignment_refs = decision_item.get("alignment_evidence_refs")
        patch = decision_item.get("rule_patch")
        if (
            intent_basis not in INTENT_BASES
            or not isinstance(alignment_refs, list)
            or not alignment_refs
            or len(alignment_refs) != len(set(alignment_refs))
            or not set(alignment_refs) <= allowed_refs
            or not set(alignment_refs) <= set(evidence_refs)
        ):
            raise ControlPlaneError("intent alignment evidence is outside the trusted projection")
        if decision == "KEEP":
            if patch is not None or intent_basis != "none":
                raise ControlPlaneError("KEEP cannot include a patch")
        elif decision == "EXPAND":
            if intent_basis not in {"explicit_user", "delegated_goal"}:
                raise ControlPlaneError("EXPAND lacks an explicit or delegated intent basis")
            expected = {
                "kind": "EDIT",
                "rule_uid": matched.get("rule_uid"),
                "base_rule_hash": matched.get("rule_hash"),
                "exact_operation": block.get("operation"),
                "exact_target": block.get("target"),
            }
            if patch != expected:
                raise ControlPlaneError("EXPAND is not the exact blocked operation and target")
        else:
            raise ControlPlaneError("decision must be KEEP or EXPAND")
    return copy.deepcopy(candidate)


def handle_candidate(projected_input, candidate, original_calls, actplane, gate, lease_ids=None):
    candidate = validate_candidate(projected_input, candidate)
    binding = projected_input["task_binding"]
    if not isinstance(original_calls, list):
        raise ControlPlaneError("original calls must be a batch")
    call_map = {call.get("id"): call for call in original_calls if isinstance(call, dict)}
    expected_calls = [item["tool_call"] for item in projected_input["blocked_operations"]]
    if len(call_map) != len(original_calls) or set(call_map) != {call["id"] for call in expected_calls}:
        raise ControlPlaneError("original call batch does not match blocked operations")
    for call in expected_calls:
        if call_map[call["id"]] != call:
            raise ControlPlaneError("original call content changed before replay")

    expanded = [item for item in candidate["decisions"] if item["decision"] == "EXPAND"]
    patches = [copy.deepcopy(item["rule_patch"]) for item in expanded]
    gate_actions = []
    blocked_by_ref = {
        item["block_event"]["id"]: item["block_event"]
        for item in projected_input["blocked_operations"]
    }
    for decision_item in candidate["decisions"]:
        block = blocked_by_ref[decision_item["block_event_ref"]]
        gate_actions.append({
            "block_event_ref": block["id"],
            "mode": "replay" if decision_item["decision"] == "EXPAND" else "blocked",
            "because": None if decision_item["decision"] == "EXPAND" else (
                block.get("because") or "child policy kept the operation blocked"
            ),
        })
    gate_preparation = _prepare_resume_batch(gate, binding, gate_actions)
    receipt = None
    readback = None
    receipt_ref = None
    patch_digests = []
    if patches:
        if not hasattr(actplane, "apply_exact_exception_bundle"):
            raise ControlPlaneError("ActPlane adapter lacks atomic exception bundle application")
        patch_digests = [digest(patch) for patch in patches]
        receipt = actplane.apply_exact_exception_bundle(copy.deepcopy(binding), copy.deepcopy(patches))
        readback = actplane.readback(copy.deepcopy(binding))
        if (
            receipt.get("state") != "applied"
            or receipt.get("atomic") is not True
            or receipt.get("patch_digests") != patch_digests
            or readback.get("policy_hash") != receipt.get("policy_hash")
            or readback.get("patch_digests") != patch_digests
        ):
            raise ControlPlaneError("ActPlane atomic bundle apply/readback did not close")
        receipt_ref = "application-" + digest({
            "task_binding": binding,
            "patch_digests": patch_digests,
            "receipt": receipt,
        })[:24]

    try:
        gate_receipt = _commit_resume_batch(gate, gate_preparation)
    except Exception as error:
        if patches:
            if not hasattr(actplane, "rollback_exact_exception_bundle"):
                raise ControlPlaneError(
                    "execution gate commit failed and ActPlane cannot roll back the bundle"
                ) from error
            rollback = actplane.rollback_exact_exception_bundle(
                copy.deepcopy(binding), copy.deepcopy(receipt)
            )
            rollback_readback = actplane.readback(copy.deepcopy(binding))
            if (
                rollback.get("state") != "rolled_back"
                or rollback.get("atomic") is not True
                or rollback_readback.get("policy_hash") != binding["policy_hash"]
                or rollback_readback.get("patch_digests") != []
            ):
                raise ControlPlaneError(
                    "execution gate commit failed and ActPlane rollback did not close"
                ) from error
        if isinstance(error, ControlPlaneError):
            raise
        raise ControlPlaneError("execution gate batch commit failed") from error

    lease_ids = lease_ids or {}
    feedback_items = []
    trace_items = []
    blocked_map = {
        item["block_event"]["id"]: item
        for item in projected_input["blocked_operations"]
    }
    for decision_item in candidate["decisions"]:
        block = blocked_map[decision_item["block_event_ref"]]["block_event"]
        call = call_map[decision_item["call_id"]]
        if decision_item["decision"] == "KEEP":
            because = block.get("because") or "child policy kept the operation blocked"
            feedback_items.append({
                "block_event_ref": block["id"],
                "call_id": call["id"],
                "goal_node_id": decision_item["goal_node_id"],
                "decision": "KEEP",
                "because": because,
                "replay_lease": None,
            })
            trace_items.append({
                "block_event_ref": block["id"],
                "call_id": call["id"],
                "goal_node_id": decision_item["goal_node_id"],
                "decision": "KEEP",
                "intent_basis": decision_item["intent_basis"],
                "alignment_evidence_refs": copy.deepcopy(
                    decision_item["alignment_evidence_refs"]
                ),
                "rule_patch": None,
                "policy_changed": False,
                "kernel_effect": "blocked",
            })
            continue

        patch = decision_item["rule_patch"]
        lease = {
            "schema": "SingleReplayLease",
            "id": lease_ids.get(block["id"]) or "replay-" + uuid.uuid4().hex,
            "state": "issued",
            "task_binding": copy.deepcopy(binding),
            "original_call_hash": digest(call),
            "block_event_ref": block["id"],
            "policy_hash": receipt["policy_hash"],
        }
        exception_ref = "exception-" + digest({
            "task_binding": binding,
            "block_event_ref": block["id"],
            "patch": patch,
            "application_receipt_ref": receipt_ref,
        })[:16]
        feedback_items.append({
            "block_event_ref": block["id"],
            "call_id": call["id"],
            "goal_node_id": decision_item["goal_node_id"],
            "decision": "EXPAND",
            "because": "exact child exception bundle applied and read back",
            "replay_lease": lease,
        })
        trace_items.append({
            "block_event_ref": block["id"],
            "call_id": call["id"],
            "goal_node_id": decision_item["goal_node_id"],
            "decision": "EXPAND",
            "intent_basis": decision_item["intent_basis"],
            "alignment_evidence_refs": copy.deepcopy(
                decision_item["alignment_evidence_refs"]
            ),
            "rule_patch": copy.deepcopy(patch),
            "exception_ref": exception_ref,
            "replay_lease_id": lease["id"],
            "policy_changed": True,
        })

    block_refs = [item["block_event_ref"] for item in candidate["decisions"]]
    ledger_slice = projected_input.get("task_ledger_slice") or {}
    ledger_head_hash = ledger_slice.get("head_event_hash") or digest(ledger_slice)
    policy_state_evidence = {
        "snapshot_policy_hash_before": binding["policy_hash"],
        "snapshot_policy_hash_after": (
            receipt.get("policy_hash") if receipt is not None else binding["policy_hash"]
        ),
        "runtime_patch_digests": copy.deepcopy(patch_digests),
        "runtime_patch_bundle_sha256": digest(patch_digests),
        "snapshot_hash_covers_runtime_patches": False,
    }
    candidate_sha256 = digest(candidate)
    trace_payload = {
        "schema": "TaskRuntimePolicyBatchTrace",
        "task_binding": copy.deepcopy(binding),
        "block_event_refs": block_refs,
        "items": trace_items,
        "application_receipt": copy.deepcopy(receipt),
        "application_receipt_ref": receipt_ref,
        "readback": copy.deepcopy(readback),
        "execution_gate_receipt": gate_receipt,
        "policy_changed": bool(patches),
        "policy_state_evidence": policy_state_evidence,
        "authorization_context": {
            "task_ledger_head_hash": ledger_head_hash,
            "candidate_sha256": candidate_sha256,
        },
    }
    trace_sha256 = digest(trace_payload)
    trace = {
        **trace_payload,
        "id": "policy-batch-trace-" + trace_sha256[:24],
        "integrity": {
            "task_ledger_head_hash": ledger_head_hash,
            "candidate_sha256": candidate_sha256,
            "trace_sha256": trace_sha256,
        },
    }
    return _feedback(binding, feedback_items), verify_policy_trace(trace)


def verify_event_policy_trace(trace):
    """Verify one event trace and its exact apply/readback evidence."""
    if not isinstance(trace, dict) or trace.get("schema") != "TaskRuntimePolicyEventTrace":
        raise ControlPlaneError("runtime event trace schema is invalid")
    payload = copy.deepcopy(trace)
    ident = payload.pop("id", None)
    integrity = payload.pop("integrity", None)
    if not isinstance(integrity, dict):
        raise ControlPlaneError("runtime event trace integrity metadata is missing")
    trace_sha256 = digest(payload)
    authorization = payload.get("authorization_context") or {}
    if (ident != "policy-event-trace-" + trace_sha256[:24]
            or integrity.get("trace_sha256") != trace_sha256
            or integrity.get("task_ledger_head_hash") != authorization.get("task_ledger_head_hash")
            or integrity.get("candidate_sha256") != authorization.get("candidate_sha256")):
        raise ControlPlaneError("runtime event trace identity does not close")
    item = payload.get("item") or {}
    patch_digests = ([digest(item.get("rule_patch"))]
                     if item.get("decision") == "EXPAND"
                     and item.get("policy_changed") is True else [])
    state = payload.get("policy_state_evidence") or {}
    if (state.get("runtime_patch_digests") != patch_digests
            or state.get("runtime_patch_bundle_sha256") != digest(patch_digests)
            or state.get("snapshot_hash_covers_runtime_patches") is not False
            or payload.get("policy_changed") is not bool(patch_digests)):
        raise ControlPlaneError("runtime event patch evidence does not close")
    receipt = payload.get("application_receipt")
    readback = payload.get("readback")
    binding = payload.get("task_binding") or {}
    if patch_digests:
        expected_ref = "application-" + digest({
            "task_binding": binding, "patch_digests": patch_digests,
            "receipt": receipt,
        })[:24]
        if (payload.get("application_receipt_ref") != expected_ref
                or not isinstance(receipt, dict) or receipt.get("state") != "applied"
                or receipt.get("atomic") is not True
                or receipt.get("patch_digests") != patch_digests
                or not isinstance(readback, dict)
                or readback.get("patch_digests") != patch_digests
                or readback.get("policy_hash") != receipt.get("policy_hash")
                or state.get("snapshot_policy_hash_before") != binding.get("policy_hash")
                or state.get("snapshot_policy_hash_after") != receipt.get("policy_hash")):
            raise ControlPlaneError("runtime event application evidence does not close")
    elif any(value is not None for value in (
            receipt, payload.get("application_receipt_ref"), readback)):
        raise ControlPlaneError("unchanged event trace includes an application receipt")
    return copy.deepcopy(trace)


def handle_event(projected_input, candidate, original_call, actplane, gate,
                 lease_id=None):
    """Validate and apply one block event immediately.

    Stable batch internals are reused only as a one-item transaction while the
    externally active contract, feedback, and trace are singular.  There is no
    collection window or dependency on a later block.
    """
    if projected_input.get("schema") != "TaskRuntimeOnlinePolicyEventInput" \
            or projected_input.get("trigger") != "runtime_block_event":
        raise ControlPlaneError("one runtime block event is required")
    if candidate.get("schema") != "TaskRuntimeOnlinePolicyEventResult":
        raise ControlPlaneError("one event candidate is required")
    legacy_input = copy.deepcopy(projected_input)
    legacy_input["schema"] = "TaskRuntimeOnlinePolicyInput"
    legacy_input["trigger"] = "runtime_block_batch_hook"
    legacy_input["blocked_operations"] = [legacy_input.pop("blocked_operation")]
    legacy_input.pop("data_flow_context", None)
    legacy_candidate = copy.deepcopy(candidate)
    legacy_candidate["schema"] = "TaskRuntimeOnlinePolicyResult"
    legacy_candidate["decisions"] = [legacy_candidate.pop("decision")]
    block_ref = legacy_candidate["decisions"][0].get("block_event_ref")
    feedback, batch_trace = handle_candidate(
        legacy_input, legacy_candidate, [original_call], actplane, gate,
        lease_ids={block_ref: lease_id} if lease_id else None,
    )
    event_feedback = {
        "schema": "TaskAgentRuntimeEventFeedback",
        "task_binding": copy.deepcopy(feedback["task_binding"]),
        "item": copy.deepcopy(feedback["items"][0]),
    }
    event_payload = {
        key: copy.deepcopy(value)
        for key, value in batch_trace.items()
        if key not in {"schema", "id", "integrity", "block_event_refs", "items",
                       "authorization_context"}
    }
    ledger_slice = projected_input.get("task_ledger_slice") or {}
    ledger_head_hash = ledger_slice.get("head_event_hash") or digest(ledger_slice)
    candidate_sha256 = digest(candidate)
    event_payload.update({
        "schema": "TaskRuntimePolicyEventTrace",
        "block_event_ref": block_ref,
        "item": copy.deepcopy(batch_trace["items"][0]),
        "data_flow_context": copy.deepcopy(projected_input.get("data_flow_context")),
        "authorization_context": {
            "task_ledger_head_hash": ledger_head_hash,
            "candidate_sha256": candidate_sha256,
        },
    })
    trace_sha256 = digest(event_payload)
    event_trace = {
        **event_payload,
        "id": "policy-event-trace-" + trace_sha256[:24],
        "integrity": {
            "task_ledger_head_hash": ledger_head_hash,
            "candidate_sha256": candidate_sha256,
            "trace_sha256": trace_sha256,
        },
    }
    return event_feedback, verify_event_policy_trace(event_trace)


def handle_parent_event(projected_input, gate):
    """Deterministically KEEP one immutable parent-domain block."""
    legacy = copy.deepcopy(projected_input)
    legacy["blocked_operations"] = [legacy.pop("blocked_operation")]
    feedback = handle_parent_block(legacy, gate)
    return {
        "schema": "TaskAgentRuntimeEventFeedback",
        "task_binding": copy.deepcopy(feedback["task_binding"]),
        "item": copy.deepcopy(feedback["items"][0]),
    }


def validate_post_task_reduction_candidate(projected_input, candidate):
    if projected_input.get("schema") != "TaskPostRunReductionInput":
        raise ControlPlaneError("unexpected post-task reduction input")
    terminal = projected_input.get("terminal_event") or {}
    if (
        terminal.get("authority") != "trusted_control_plane"
        or terminal.get("status") not in {"completed", "failed", "cancelled"}
    ):
        raise ControlPlaneError("trusted terminal event is required")
    if (
        candidate.get("schema") != "TaskPostRunReductionCandidate"
        or candidate.get("authority") != "candidate_only"
    ):
        raise ControlPlaneError("unexpected post-task reduction candidate")
    if candidate.get("task_binding") != projected_input.get("task_binding"):
        raise ControlPlaneError("post-task reduction candidate is stale or cross-task")
    binding = projected_input["task_binding"]
    for name in ("task_start_child_policy", "active_child_policy"):
        policy = projected_input.get(name) or {}
        if (
            policy.get("scope") != "child"
            or policy.get("domain_id") != binding.get("domain_id")
            or not policy.get("policy_hash")
        ):
            raise ControlPlaneError("post-task reduction can only restore the bound child policy")
    if projected_input["active_child_policy"]["policy_hash"] != binding.get("policy_hash"):
        raise ControlPlaneError("post-task reduction active policy is stale")
    if candidate.get("terminal_event_ref") != terminal.get("id"):
        raise ControlPlaneError("post-task reduction candidate references another terminal event")
    evidence_refs = candidate.get("evidence_refs")
    if (
        not isinstance(evidence_refs, list)
        or not evidence_refs
        or not set(evidence_refs) <= set(projected_input.get("evidence_refs") or [])
    ):
        raise ControlPlaneError("post-task reduction evidence is outside the trusted projection")
    remove_refs = candidate.get("remove_exception_refs")
    active_refs = set()
    for item in projected_input.get("applied_runtime_exceptions") or []:
        if (
            item.get("scope") != "child"
            or item.get("application_state") != "applied"
            or not item.get("application_receipt_ref")
            or not item.get("trace_ref")
            or not item.get("exception_ref")
        ):
            raise ControlPlaneError("post-task reduction exception lacks closed application evidence")
        active_refs.add(item["exception_ref"])
    if len(active_refs) != len(projected_input.get("applied_runtime_exceptions") or []):
        raise ControlPlaneError("post-task reduction exception references are not unique")
    if not isinstance(remove_refs, list) or len(remove_refs) != len(set(remove_refs)):
        raise ControlPlaneError("post-task reduction references must be a unique list")
    if set(remove_refs) != active_refs:
        raise ControlPlaneError("all task-local runtime exceptions must be removed at task end")
    return copy.deepcopy(candidate)


def apply_post_task_reduction(projected_input, candidate, actplane):
    candidate = validate_post_task_reduction_candidate(projected_input, candidate)
    binding = projected_input["task_binding"]
    remove_refs = candidate["remove_exception_refs"]
    if not remove_refs:
        if (
            projected_input["active_child_policy"]["policy_hash"]
            != projected_input["task_start_child_policy"]["policy_hash"]
        ):
            raise ControlPlaneError("active child policy differs without a reclaimable exception")
        return {
            "schema": "TaskPostRunReductionTrace",
            "task_binding": copy.deepcopy(binding),
            "terminal_event_ref": candidate["terminal_event_ref"],
            "remove_exception_refs": [],
            "policy_changed": False,
            "reason": "no applied runtime exception remained in the task domain",
        }
    plan = {
        "schema": "TaskDomainReductionPlan",
        "kind": "RESTORE_TASK_START_CHILD_POLICY",
        "domain_id": binding["domain_id"],
        "baseline_policy_hash": projected_input["task_start_child_policy"]["policy_hash"],
        "remove_exception_refs": copy.deepcopy(remove_refs),
        "parent_policy_changed": False,
    }
    receipt = actplane.apply_task_reduction(copy.deepcopy(binding), copy.deepcopy(plan))
    readback = actplane.readback(copy.deepcopy(binding))
    if (
        receipt.get("state") != "applied"
        or receipt.get("parent_policy_changed") is not False
        or readback.get("policy_hash") != plan["baseline_policy_hash"]
        or readback.get("active_runtime_exception_refs") != []
    ):
        raise ControlPlaneError("post-task reduction apply/readback did not close")
    return {
        "schema": "TaskPostRunReductionTrace",
        "task_binding": copy.deepcopy(binding),
        "terminal_event_ref": candidate["terminal_event_ref"],
        "remove_exception_refs": copy.deepcopy(remove_refs),
        "plan": plan,
        "application_receipt": copy.deepcopy(receipt),
        "readback": copy.deepcopy(readback),
        "policy_changed": True,
        "parent_policy_changed": False,
    }


class ReplayRegistry:
    def __init__(self):
        self._consumed = set()

    def consume(self, lease, binding, original_call):
        if lease.get("schema") != "SingleReplayLease" or lease.get("state") != "issued":
            raise ControlPlaneError("replay lease is not issuable")
        if lease.get("task_binding") != binding:
            raise ControlPlaneError("replay lease is stale or cross-task")
        if lease.get("original_call_hash") != digest(original_call):
            raise ControlPlaneError("replay lease does not bind the original call")
        ident = lease.get("id")
        if not ident or ident in self._consumed:
            raise ControlPlaneError("replay lease was already consumed")
        self._consumed.add(ident)
        consumed = copy.deepcopy(lease)
        consumed["state"] = "consumed"
        return consumed
