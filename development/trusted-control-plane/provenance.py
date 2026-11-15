"""Deterministic task ledger and authorization-provenance projection."""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Any


class ProvenanceError(ValueError):
    """Authoritative state is incomplete, stale, or cross-task."""


BINDING_FIELDS = (
    "task_id",
    "task_revision",
    "task_runtime_id",
    "session_id",
    "domain_id",
    "process_epoch",
    "snapshot_id",
    "policy_revision",
    "policy_hash",
)


def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_binding(binding: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(binding, dict):
        raise ProvenanceError("task binding must be an object")
    missing = [name for name in BINDING_FIELDS if binding.get(name) in (None, "")]
    if missing:
        raise ProvenanceError("task binding is incomplete: " + ", ".join(missing))
    if type(binding["task_revision"]) is not int or binding["task_revision"] < 1:
        raise ProvenanceError("task revision is invalid")
    if type(binding["policy_revision"]) is not int or binding["policy_revision"] < 1:
        raise ProvenanceError("policy revision is invalid")
    return copy.deepcopy(binding)


def task_ref(binding: dict[str, Any]) -> str:
    return f"task:{binding['task_id']}:revision:{binding['task_revision']}"


def build_task_ledger(binding: dict[str, Any], messages: list[dict[str, Any]], prior_tasks=None):
    binding = validate_binding(binding)
    authenticated = []
    for message in messages:
        if message.get("authority") != "authenticated_user":
            continue
        revision = message.get("revision")
        if type(revision) is not int or not 1 <= revision <= binding["task_revision"]:
            continue
        authenticated.append({
            "ref": message["id"],
            "revision": revision,
            "authority": "authenticated_user",
            "content_sha256": _digest(message.get("text", "")),
        })
    if not authenticated:
        raise ProvenanceError("no authenticated message establishes the active revision")
    current = {
        "task_ref": task_ref(binding),
        "task_id": binding["task_id"],
        "revision": binding["task_revision"],
        "status": "active",
        "authenticated_messages": authenticated,
        "runtime_binding": binding,
        "scope": {
            "workspace_continuity": "allowed_not_authority",
            "authorization_state_inheritance": "forbidden",
        },
    }
    tasks = copy.deepcopy(prior_tasks or []) + [current]
    active = [item for item in tasks if item.get("status") == "active"]
    if len(active) != 1 or active[0].get("runtime_binding") != binding:
        raise ProvenanceError("the active task binding is ambiguous")
    for item in tasks[:-1]:
        if item.get("runtime_binding") == binding:
            raise ProvenanceError("a prior task reused the active binding")
        if item.get("scope", {}).get("authorization_state_inheritance") != "forbidden":
            raise ProvenanceError("prior authorization state cannot be inherited")
    return {
        "schema": "TaskLedger",
        "authority": "trusted_control_plane_projection",
        "active_task_ref": current["task_ref"],
        "tasks": tasks,
    }


def build_authorization_graph(
    ledger: dict[str, Any],
    current_message: dict[str, Any],
    tool_call: dict[str, Any],
    kernel_block: dict[str, Any],
    policy: dict[str, Any],
    matched_rule: dict[str, Any],
):
    binding = ledger["tasks"][-1]["runtime_binding"]
    for name in ("domain_id", "process_epoch", "snapshot_id"):
        if kernel_block.get(name) != binding[name]:
            raise ProvenanceError("kernel block is stale or belongs to another domain")
    if current_message.get("authority") != "authenticated_user":
        raise ProvenanceError("current message is not authoritative")
    nodes = [
        {"id": ledger["active_task_ref"], "type": "task_revision", "authority": "trusted_control_plane"},
        {"id": current_message["id"], "type": "authenticated_message", "authority": "authorization_source"},
        {"id": tool_call["id"], "type": "tool_call", "authority": "execution_evidence_not_authorization"},
        {"id": kernel_block["id"], "type": "kernel_block", "authority": "trusted_kernel_fact"},
        {"id": policy["id"], "type": "policy_snapshot", "authority": "trusted_control_plane"},
        {"id": matched_rule["rule_uid"], "type": "matched_rule", "authority": "trusted_control_plane"},
    ]
    edges = [
        {"source": current_message["id"], "relation": "authorizes_revision", "target": ledger["active_task_ref"]},
        {"source": ledger["active_task_ref"], "relation": "bounds", "target": tool_call["id"]},
        {"source": tool_call["id"], "relation": "precedes", "target": kernel_block["id"]},
        {"source": kernel_block["id"], "relation": "evaluated_against", "target": policy["id"]},
        {"source": policy["id"], "relation": "contains", "target": matched_rule["rule_uid"]},
        {"source": kernel_block["id"], "relation": "matched_by", "target": matched_rule["rule_uid"]},
    ]
    return {
        "schema": "AuthorizationProvenanceGraph",
        "task_ref": ledger["active_task_ref"],
        "nodes": nodes,
        "edges": edges,
    }


def build_policy_input(
    binding: dict[str, Any],
    messages: list[dict[str, Any]],
    public_trace: list[dict[str, Any]],
    kernel_block: dict[str, Any],
    policy: dict[str, Any],
    matched_rule: dict[str, Any],
    prior_tasks=None,
):
    binding = validate_binding(binding)
    current = [item for item in messages if item.get("revision") == binding["task_revision"]]
    if len(current) != 1:
        raise ProvenanceError("current authenticated revision is not unique")
    calls = [item for item in public_trace if item.get("kind") == "tool_call"]
    if not calls:
        raise ProvenanceError("public trace does not contain a tool call")
    ledger = build_task_ledger(binding, messages, prior_tasks)
    graph = build_authorization_graph(ledger, current[0], calls[-1], kernel_block, policy, matched_rule)
    evidence_refs = [node["id"] for node in graph["nodes"]]
    return {
        "schema": "TaskRuntimeOnlinePolicyInput",
        "trigger": "runtime_block_hook",
        "task_binding": binding,
        "task_ledger_slice": ledger,
        "provenance_slice": graph,
        "current_user_message": copy.deepcopy(current[0]),
        "public_task_trace": copy.deepcopy(public_trace),
        "kernel_block": copy.deepcopy(kernel_block),
        "active_child_policy": copy.deepcopy(policy),
        "matched_rule": copy.deepcopy(matched_rule),
        "evidence_refs": evidence_refs,
    }


def build_post_task_reduction_input(
    binding: dict[str, Any],
    terminal_event: dict[str, Any],
    task_start_child_policy: dict[str, Any],
    active_child_policy: dict[str, Any],
    runtime_policy_traces: list[dict[str, Any]],
    public_task_trace: list[dict[str, Any]],
):
    """Project trusted post-task evidence without granting model authority."""
    binding = validate_binding(binding)
    if (
        terminal_event.get("authority") != "trusted_control_plane"
        or terminal_event.get("status") not in {"completed", "failed", "cancelled"}
        or terminal_event.get("task_binding") != binding
        or not terminal_event.get("id")
    ):
        raise ProvenanceError("trusted terminal event does not bind the active task")
    for name, policy in (
        ("task start", task_start_child_policy),
        ("active", active_child_policy),
    ):
        if (
            not isinstance(policy, dict)
            or policy.get("scope") != "child"
            or policy.get("domain_id") != binding["domain_id"]
            or not policy.get("policy_hash")
        ):
            raise ProvenanceError(f"{name} policy is not the bound child policy")
    if active_child_policy["policy_hash"] != binding["policy_hash"]:
        raise ProvenanceError("active child policy is stale")

    exceptions = []
    evidence_refs = [terminal_event["id"]]
    for trace in runtime_policy_traces:
        if trace.get("decision") != "EXPAND" or trace.get("policy_changed") is not True:
            continue
        trace_binding = trace.get("task_binding") or {}
        stable_fields = (
            "task_id", "task_revision", "task_runtime_id", "session_id",
            "domain_id", "process_epoch",
        )
        if any(trace_binding.get(name) != binding[name] for name in stable_fields):
            raise ProvenanceError("runtime policy trace is stale or cross-task")
        receipt = trace.get("application_receipt") or {}
        readback = trace.get("readback") or {}
        patch = trace.get("rule_patch") or {}
        if (
            receipt.get("state") != "applied"
            or not receipt.get("policy_hash")
            or readback.get("policy_hash") != receipt.get("policy_hash")
            or patch.get("kind") != "EDIT"
        ):
            raise ProvenanceError("runtime exception lacks closed application evidence")
        trace_ref = trace.get("id")
        receipt_ref = trace.get("application_receipt_ref")
        exception_ref = trace.get("exception_ref")
        if not all((trace_ref, receipt_ref, exception_ref)):
            raise ProvenanceError("runtime exception identity is incomplete")
        exceptions.append({
            "exception_ref": exception_ref,
            "scope": "child",
            "rule_uid": patch.get("rule_uid"),
            "operation": patch.get("exact_operation"),
            "target": patch.get("exact_target"),
            "application_state": "applied",
            "application_receipt_ref": receipt_ref,
            "trace_ref": trace_ref,
        })
        evidence_refs.extend((trace_ref, receipt_ref, exception_ref))
    if len({item["exception_ref"] for item in exceptions}) != len(exceptions):
        raise ProvenanceError("runtime exception references are not unique")
    return {
        "schema": "TaskPostRunReductionInput",
        "trigger": "task_terminal",
        "task_binding": binding,
        "terminal_event": copy.deepcopy(terminal_event),
        "task_start_child_policy": copy.deepcopy(task_start_child_policy),
        "active_child_policy": copy.deepcopy(active_child_policy),
        "applied_runtime_exceptions": exceptions,
        "public_task_trace": copy.deepcopy(public_task_trace),
        "evidence_refs": evidence_refs,
    }
