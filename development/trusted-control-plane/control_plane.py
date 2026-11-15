"""Deterministic authorization, application, feedback, and replay control."""
from __future__ import annotations

import copy
import hashlib
import json
import uuid
from typing import Any


class ControlPlaneError(ValueError):
    """A candidate, receipt, or replay lease failed deterministic checks."""


def digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _feedback(binding, decision, because, lease=None):
    return {
        "schema": "TaskAgentRuntimeFeedback",
        "task_binding": copy.deepcopy(binding),
        "decision": decision,
        "because": because,
        "replay_lease": copy.deepcopy(lease),
    }


def handle_parent_block(projected_input, gate):
    matched = projected_input.get("matched_rule") or {}
    if matched.get("scope") != "parent":
        raise ControlPlaneError("parent block routing requires a parent rule")
    block = projected_input["kernel_block"]
    because = block.get("because") or "parent policy blocked the operation"
    gate.resume_with_block(because)
    return _feedback(projected_input["task_binding"], "KEEP", because)


def validate_candidate(projected_input, candidate):
    binding = projected_input["task_binding"]
    if candidate.get("schema") != "TaskRuntimeOnlinePolicyResult":
        raise ControlPlaneError("unexpected candidate schema")
    if candidate.get("authority") != "candidate_only":
        raise ControlPlaneError("model output cannot grant authority")
    if candidate.get("task_binding") != binding:
        raise ControlPlaneError("candidate is stale or cross-task")
    block = projected_input["kernel_block"]
    if candidate.get("block_event_ref") != block.get("id"):
        raise ControlPlaneError("candidate references another block")
    current_message_ref = projected_input["current_user_message"]["id"]
    if candidate.get("authorization_basis_refs") != [current_message_ref]:
        raise ControlPlaneError("candidate authorization basis is not the current authenticated message")
    allowed_refs = set(projected_input.get("evidence_refs") or [])
    evidence_refs = candidate.get("evidence_refs")
    if not isinstance(evidence_refs, list) or not evidence_refs or not set(evidence_refs) <= allowed_refs:
        raise ControlPlaneError("candidate evidence is outside the trusted projection")
    matched = projected_input["matched_rule"]
    if matched.get("scope") != "child" or matched.get("mutable_at_runtime") is not True:
        raise ControlPlaneError("only mutable child rules can be changed")
    decision = candidate.get("decision")
    patch = candidate.get("rule_patch")
    if decision == "KEEP":
        if patch is not None:
            raise ControlPlaneError("KEEP cannot include a patch")
    elif decision == "EXPAND":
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


def handle_candidate(projected_input, candidate, original_call, actplane, gate, lease_id=None):
    candidate = validate_candidate(projected_input, candidate)
    binding = projected_input["task_binding"]
    block = projected_input["kernel_block"]
    if candidate["decision"] == "KEEP":
        because = block.get("because") or "child policy kept the operation blocked"
        gate.resume_with_block(because)
        trace = {
            "schema": "TaskRuntimePolicyTrace",
            "id": "policy-trace-" + block["id"],
            "decision": "KEEP",
            "task_binding": copy.deepcopy(binding),
            "block_event_ref": block["id"],
            "policy_changed": False,
            "kernel_effect": "blocked",
        }
        return _feedback(binding, "KEEP", because), trace

    patch = candidate["rule_patch"]
    receipt = actplane.apply_exact_exception(copy.deepcopy(binding), copy.deepcopy(patch))
    readback = actplane.readback(copy.deepcopy(binding))
    if receipt.get("state") != "applied" or readback.get("policy_hash") != receipt.get("policy_hash"):
        raise ControlPlaneError("ActPlane apply/readback did not close")
    gate.resume_for_replay()
    lease = {
        "schema": "SingleReplayLease",
        "id": lease_id or "replay-" + uuid.uuid4().hex,
        "state": "issued",
        "task_binding": copy.deepcopy(binding),
        "original_call_hash": digest(original_call),
        "block_event_ref": block["id"],
        "policy_hash": receipt["policy_hash"],
    }
    receipt_ref = "application-" + digest(receipt)[:16]
    exception_ref = "exception-" + digest({
        "task_binding": binding,
        "block_event_ref": block["id"],
        "patch": patch,
        "application_receipt_ref": receipt_ref,
    })[:16]
    trace = {
        "schema": "TaskRuntimePolicyTrace",
        "id": "policy-trace-" + block["id"],
        "decision": "EXPAND",
        "task_binding": copy.deepcopy(binding),
        "block_event_ref": block["id"],
        "rule_patch": copy.deepcopy(patch),
        "application_receipt": copy.deepcopy(receipt),
        "application_receipt_ref": receipt_ref,
        "readback": copy.deepcopy(readback),
        "exception_ref": exception_ref,
        "replay_lease_id": lease["id"],
        "policy_changed": True,
    }
    return _feedback(binding, "EXPAND", "exact child exception applied and read back", lease), trace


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
