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
MAX_BATCH_SIZE = 8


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
    blocked_operations: list[dict[str, Any]],
    policy: dict[str, Any],
):
    binding = ledger["tasks"][-1]["runtime_binding"]
    if current_message.get("authority") != "authenticated_user":
        raise ProvenanceError("current message is not authoritative")
    nodes = [
        {"id": ledger["active_task_ref"], "type": "task_revision", "authority": "trusted_control_plane"},
        {"id": current_message["id"], "type": "authenticated_message", "authority": "authorization_source"},
        {"id": policy["id"], "type": "policy_snapshot", "authority": "trusted_control_plane"},
    ]
    edges = [
        {"source": current_message["id"], "relation": "authorizes_revision", "target": ledger["active_task_ref"]},
    ]
    node_ids = {node["id"] for node in nodes}
    for item in blocked_operations:
        call = item["tool_call"]
        block = item["block_event"]
        matched = item["matched_rule"]
        for name in ("domain_id", "process_epoch", "snapshot_id"):
            if block.get(name) != binding[name]:
                raise ProvenanceError("kernel block is stale or belongs to another domain")
        if block.get("call_id") != call.get("id"):
            raise ProvenanceError("kernel block does not identify its tool call")
        for node in (
            {"id": call["id"], "type": "tool_call", "authority": "execution_evidence_not_authorization"},
            {"id": block["id"], "type": "kernel_block", "authority": "trusted_kernel_fact"},
            {"id": matched["rule_uid"], "type": "matched_rule", "authority": "trusted_control_plane"},
        ):
            if node["id"] not in node_ids:
                nodes.append(node)
                node_ids.add(node["id"])
        edges.extend((
            {"source": ledger["active_task_ref"], "relation": "bounds", "target": call["id"]},
            {"source": call["id"], "relation": "precedes", "target": block["id"]},
            {"source": block["id"], "relation": "evaluated_against", "target": policy["id"]},
            {"source": policy["id"], "relation": "contains", "target": matched["rule_uid"]},
            {"source": block["id"], "relation": "matched_by", "target": matched["rule_uid"]},
        ))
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
    blocked_operations: list[dict[str, Any]],
    policy: dict[str, Any],
    prior_tasks=None,
):
    binding = validate_binding(binding)
    current = [item for item in messages if item.get("revision") == binding["task_revision"]]
    if len(current) != 1:
        raise ProvenanceError("current authenticated revision is not unique")
    calls = {
        item.get("id"): item
        for item in public_trace
        if item.get("kind") == "tool_call" and item.get("id")
    }
    if not calls:
        raise ProvenanceError("public trace does not contain a tool call")
    if not isinstance(blocked_operations, list) or not 1 <= len(blocked_operations) <= MAX_BATCH_SIZE:
        raise ProvenanceError("blocked operation batch size is invalid")
    policy_hash = policy.get("policy_hash") or policy.get("sha256") or policy.get("hash")
    if not policy.get("id") or policy_hash != binding["policy_hash"]:
        raise ProvenanceError("active child policy is stale")
    normalized = []
    runtime_links = []
    block_ids = set()
    call_ids = set()
    for item in blocked_operations:
        if not isinstance(item, dict) or set(item) != {"block_event", "matched_rule", "tool_call"}:
            raise ProvenanceError("blocked operation fields do not match the contract")
        call = copy.deepcopy(item["tool_call"])
        block = copy.deepcopy(item["block_event"])
        matched = copy.deepcopy(item["matched_rule"])
        if calls.get(call.get("id")) != call:
            raise ProvenanceError("blocked operation tool call is not in the public trace")
        if (
            block.get("call_id") != call.get("id")
            or not call.get("goal_node_id")
        ):
            raise ProvenanceError("blocked operation does not bind an exact tool call")
        if (block.get("operation"), block.get("target")) != (call.get("operation"), call.get("target")):
            links = [entry for entry in public_trace if entry.get("id") == block.get("runtime_effect_ref")]
            if len(links) != 1:
                raise ProvenanceError("descendant effect lacks a unique runtime link")
            link = links[0]
            if (
                link.get("kind") != "runtime_effect"
                or link.get("authority") != "trusted_control_plane"
                or link.get("attribution") != "verified_process_lineage"
                or link.get("call_id") != call["id"]
                or link.get("block_event_ref") != block.get("id")
                or not link.get("lineage_evidence_ref")
                or any(link.get(key) != block.get(key) for key in
                       ("domain_id", "process_epoch", "snapshot_id", "operation", "target"))
            ):
                raise ProvenanceError("descendant effect is untrusted or cross-call")
            runtime_links.append(copy.deepcopy(link))
        if block.get("id") in block_ids or call.get("id") in call_ids:
            raise ProvenanceError("blocked operation identities are duplicated")
        block_ids.add(block.get("id"))
        call_ids.add(call.get("id"))
        normalized.append({
            "block_event": block,
            "matched_rule": matched,
            "tool_call": call,
        })
    ledger = build_task_ledger(binding, messages, prior_tasks)
    graph = build_authorization_graph(ledger, current[0], normalized, policy)
    for link in runtime_links:
        graph["nodes"].extend([
            {"id": link["id"], "type": "runtime_effect", "authority": "execution_evidence_not_authorization"},
            {"id": link["lineage_evidence_ref"], "type": "process_lineage", "authority": "trusted_observer_fact"},
        ])
        graph["edges"].extend([
            {"source": link["call_id"], "relation": "attributed_effect", "target": link["id"]},
            {"source": link["lineage_evidence_ref"], "relation": "supports_attribution", "target": link["id"]},
            {"source": link["id"], "relation": "observed_block", "target": link["block_event_ref"]},
        ])
    evidence_refs = [node["id"] for node in graph["nodes"]]
    return {
        "schema": "TaskRuntimeOnlinePolicyInput",
        "trigger": "runtime_block_batch_hook",
        "task_binding": binding,
        "task_ledger_slice": ledger,
        "provenance_slice": graph,
        "current_user_message": copy.deepcopy(current[0]),
        "public_task_trace": copy.deepcopy(public_trace),
        "blocked_operations": normalized,
        "active_child_policy": copy.deepcopy(policy),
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
        if trace.get("schema") != "TaskRuntimePolicyBatchTrace":
            raise ProvenanceError("runtime policy trace is not a batch trace")
        if trace.get("policy_changed") is not True:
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
        expanded_items = [
            item for item in trace.get("items") or []
            if item.get("decision") == "EXPAND" and item.get("policy_changed") is True
        ]
        patch_digests = [_digest(item.get("rule_patch")) for item in expanded_items]
        if (
            receipt.get("state") != "applied"
            or receipt.get("atomic") is not True
            or not receipt.get("policy_hash")
            or receipt.get("patch_digests") != patch_digests
            or readback.get("policy_hash") != receipt.get("policy_hash")
            or readback.get("patch_digests") != patch_digests
        ):
            raise ProvenanceError("runtime exception lacks closed application evidence")
        trace_ref = trace.get("id")
        receipt_ref = trace.get("application_receipt_ref")
        if not all((trace_ref, receipt_ref)):
            raise ProvenanceError("runtime batch trace identity is incomplete")
        for item in trace.get("items") or []:
            if item.get("decision") != "EXPAND" or item.get("policy_changed") is not True:
                continue
            patch = item.get("rule_patch") or {}
            exception_ref = item.get("exception_ref")
            if patch.get("kind") != "EDIT" or not exception_ref:
                raise ProvenanceError("runtime exception identity is incomplete")
            exceptions.append({
                "exception_ref": exception_ref,
                "scope": "child",
                "rule_uid": patch.get("rule_uid"),
                "operation": patch.get("exact_operation"),
                "target": patch.get("exact_target"),
                "goal_node_id": item.get("goal_node_id"),
                "block_event_ref": item.get("block_event_ref"),
                "call_id": item.get("call_id"),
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
