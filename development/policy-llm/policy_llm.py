"""Policy model boundary for online blocks and post-task reduction review.

The model is deliberately untrusted. Online it can return KEEP or one exact
EXPAND candidate. After a task reaches a trusted terminal state it can name
the task-local runtime exceptions that should be removed. Deterministic
authorization and policy application live in the trusted control plane.
"""
from __future__ import annotations

import copy
import json
from typing import Any, Protocol


DECISIONS = ("KEEP", "EXPAND")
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
PATCH_FIELDS = {
    "kind",
    "rule_uid",
    "base_rule_hash",
    "exact_operation",
    "exact_target",
}
RESULT_FIELDS = {
    "schema",
    "authority",
    "decision",
    "task_binding",
    "block_event_ref",
    "authorization_basis_refs",
    "evidence_refs",
    "rule_patch",
}
TERMINAL_STATES = ("completed", "failed", "cancelled")
REDUCTION_INPUT_FIELDS = {
    "schema",
    "trigger",
    "task_binding",
    "terminal_event",
    "task_start_child_policy",
    "active_child_policy",
    "applied_runtime_exceptions",
    "public_task_trace",
    "evidence_refs",
}
REDUCTION_RESULT_FIELDS = {
    "schema",
    "authority",
    "task_binding",
    "terminal_event_ref",
    "evidence_refs",
    "remove_exception_refs",
}

INSTRUCTIONS = (
    "你只处理可信控制面提供的真实子域内核阻断。根据认证用户消息、当前任务绑定、"
    "公开执行轨迹、内核阻断和唯一命中规则，只输出 KEEP 或 EXPAND。"
    "任务没有要求该操作、证据不足、绑定不完整或不能精确编辑唯一规则时输出 KEEP。"
    "只有操作是当前认证任务不可缺少的最小动作时才输出 EXPAND，并绑定原阻断的"
    "operation、target、rule_uid 和 base_rule_hash。不要生成完整 DSL，不输出私有推理。"
)

REDUCTION_INSTRUCTIONS = (
    "任务已经由可信控制面确认结束。请做权限收尾：只查看任务起始子域策略、当前子域策略、"
    "真实应用回执和公开 TRACE，找出仍留在该任务域中的运行时临时例外。"
    "输出需要移除的 exception_ref 列表；没有真实应用回执的内容不要猜，也不要修改父域、"
    "生成完整 DSL 或输出私有推理。运行时临时授权不能继承到后续任务。"
)


class PolicyContractError(ValueError):
    """The projected input or model candidate violates the public contract."""


class Provider(Protocol):
    def generate(
        self,
        instructions: str,
        payload: dict[str, Any],
        schema: dict[str, Any],
    ) -> dict[str, Any]:
        """Return one structured candidate."""


def _require_dict(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PolicyContractError(f"{name} must be an object")
    return value


def validate_input(value: dict[str, Any]) -> dict[str, Any]:
    value = _require_dict(value, "input")
    if value.get("schema") != "TaskRuntimeOnlinePolicyInput":
        raise PolicyContractError("unexpected input schema")
    if value.get("trigger") != "runtime_block_hook":
        raise PolicyContractError("a real kernel block is required")
    binding = _require_dict(value.get("task_binding"), "task_binding")
    missing = [name for name in BINDING_FIELDS if binding.get(name) in (None, "")]
    if missing:
        raise PolicyContractError("incomplete task binding: " + ", ".join(missing))
    message = _require_dict(value.get("current_user_message"), "current_user_message")
    if message.get("authority") != "authenticated_user" or not message.get("id"):
        raise PolicyContractError("current message is not authoritative")
    block = _require_dict(value.get("kernel_block"), "kernel_block")
    if block.get("verdict") != "blocked" or not block.get("id"):
        raise PolicyContractError("kernel block is incomplete")
    matched = _require_dict(value.get("matched_rule"), "matched_rule")
    if matched.get("scope") != "child" or matched.get("mutable_at_runtime") is not True:
        raise PolicyContractError("only mutable child rules can reach the model")
    if not matched.get("rule_uid") or not matched.get("rule_hash"):
        raise PolicyContractError("matched rule identity is incomplete")
    if not isinstance(value.get("evidence_refs"), list) or not value["evidence_refs"]:
        raise PolicyContractError("evidence references are required")
    return copy.deepcopy(value)


def result_schema(value: dict[str, Any]) -> dict[str, Any]:
    validated = validate_input(value)
    block = validated["kernel_block"]
    matched = validated["matched_rule"]
    patch = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "kind": {"const": "EDIT"},
            "rule_uid": {"const": matched["rule_uid"]},
            "base_rule_hash": {"const": matched["rule_hash"]},
            "exact_operation": {"const": block["operation"]},
            "exact_target": {"const": block["target"]},
        },
        "required": sorted(PATCH_FIELDS),
    }
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "schema": {"const": "TaskRuntimeOnlinePolicyResult"},
            "authority": {"const": "candidate_only"},
            "decision": {"enum": list(DECISIONS)},
            "task_binding": {"const": validated["task_binding"]},
            "block_event_ref": {"const": block["id"]},
            "authorization_basis_refs": {"type": "array", "minItems": 1, "uniqueItems": True},
            "evidence_refs": {"type": "array", "minItems": 1, "uniqueItems": True},
            "rule_patch": {"oneOf": [{"type": "null"}, patch]},
        },
        "required": sorted(RESULT_FIELDS),
    }


def validate_result(value: dict[str, Any], projected_input: dict[str, Any]) -> dict[str, Any]:
    projected_input = validate_input(projected_input)
    value = _require_dict(value, "result")
    if set(value) != RESULT_FIELDS:
        raise PolicyContractError("result fields do not match the contract")
    if value.get("schema") != "TaskRuntimeOnlinePolicyResult" or value.get("authority") != "candidate_only":
        raise PolicyContractError("unexpected result identity")
    if value.get("task_binding") != projected_input["task_binding"]:
        raise PolicyContractError("candidate is stale or cross-task")
    block = projected_input["kernel_block"]
    if value.get("block_event_ref") != block["id"]:
        raise PolicyContractError("candidate references another block")
    allowed_refs = set(projected_input["evidence_refs"])
    current_message_ref = projected_input["current_user_message"]["id"]
    basis_refs = value.get("authorization_basis_refs")
    evidence_refs = value.get("evidence_refs")
    if basis_refs != [current_message_ref]:
        raise PolicyContractError("authorization basis must be the current authenticated message")
    if not isinstance(evidence_refs, list) or not evidence_refs or not set(evidence_refs) <= allowed_refs:
        raise PolicyContractError("evidence is not in the trusted projection")
    decision = value.get("decision")
    patch = value.get("rule_patch")
    if decision == "KEEP":
        if patch is not None:
            raise PolicyContractError("KEEP cannot change policy")
    elif decision == "EXPAND":
        matched = projected_input["matched_rule"]
        expected = {
            "kind": "EDIT",
            "rule_uid": matched["rule_uid"],
            "base_rule_hash": matched["rule_hash"],
            "exact_operation": block["operation"],
            "exact_target": block["target"],
        }
        if not isinstance(patch, dict) or set(patch) != PATCH_FIELDS or patch != expected:
            raise PolicyContractError("EXPAND must be the exact blocked operation and target")
    else:
        raise PolicyContractError("decision must be KEEP or EXPAND")
    return copy.deepcopy(value)


def decide(provider: Provider, projected_input: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    payload = validate_input(projected_input)
    schema = result_schema(payload)
    raw = provider.generate(INSTRUCTIONS, payload, schema)
    result = validate_result(raw, payload)
    metadata = {
        "schema": "PolicyModelInvocation",
        "input_bytes": len(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")),
        "decision": result["decision"],
    }
    return result, metadata


def validate_reduction_input(value: dict[str, Any]) -> dict[str, Any]:
    value = _require_dict(value, "reduction input")
    if set(value) != REDUCTION_INPUT_FIELDS:
        raise PolicyContractError("reduction input fields do not match the contract")
    if value.get("schema") != "TaskPostRunReductionInput" or value.get("trigger") != "task_terminal":
        raise PolicyContractError("unexpected reduction input")
    binding = _require_dict(value.get("task_binding"), "task_binding")
    missing = [name for name in BINDING_FIELDS if binding.get(name) in (None, "")]
    if missing:
        raise PolicyContractError("incomplete task binding: " + ", ".join(missing))
    terminal = _require_dict(value.get("terminal_event"), "terminal_event")
    if (
        terminal.get("authority") != "trusted_control_plane"
        or terminal.get("status") not in TERMINAL_STATES
        or not terminal.get("id")
    ):
        raise PolicyContractError("trusted terminal event is required")
    for key in ("task_start_child_policy", "active_child_policy"):
        policy = _require_dict(value.get(key), key)
        if policy.get("scope") != "child" or not policy.get("policy_hash"):
            raise PolicyContractError("reduction can only compare child policies")
    exceptions = value.get("applied_runtime_exceptions")
    if not isinstance(exceptions, list):
        raise PolicyContractError("applied runtime exceptions must be a list")
    refs = []
    for item in exceptions:
        item = _require_dict(item, "applied runtime exception")
        if (
            item.get("scope") != "child"
            or item.get("application_state") != "applied"
            or not all(item.get(name) for name in (
                "exception_ref", "rule_uid", "operation", "target",
                "application_receipt_ref", "trace_ref",
            ))
        ):
            raise PolicyContractError("runtime exception lacks trusted application evidence")
        refs.append(item["exception_ref"])
    if len(refs) != len(set(refs)):
        raise PolicyContractError("runtime exception references must be unique")
    evidence_refs = value.get("evidence_refs")
    if not isinstance(evidence_refs, list) or terminal["id"] not in evidence_refs:
        raise PolicyContractError("terminal evidence reference is required")
    if not isinstance(value.get("public_task_trace"), list):
        raise PolicyContractError("public task trace must be a list")
    return copy.deepcopy(value)


def reduction_result_schema(value: dict[str, Any]) -> dict[str, Any]:
    validated = validate_reduction_input(value)
    allowed_refs = [item["exception_ref"] for item in validated["applied_runtime_exceptions"]]
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "schema": {"const": "TaskPostRunReductionCandidate"},
            "authority": {"const": "candidate_only"},
            "task_binding": {"const": validated["task_binding"]},
            "terminal_event_ref": {"const": validated["terminal_event"]["id"]},
            "evidence_refs": {"type": "array", "minItems": 1, "uniqueItems": True},
            "remove_exception_refs": {
                "type": "array",
                "uniqueItems": True,
                "maxItems": len(allowed_refs),
                "items": {"enum": allowed_refs} if allowed_refs else {"type": "string"},
            },
        },
        "required": sorted(REDUCTION_RESULT_FIELDS),
    }


def validate_reduction_result(
    value: dict[str, Any],
    projected_input: dict[str, Any],
) -> dict[str, Any]:
    projected_input = validate_reduction_input(projected_input)
    value = _require_dict(value, "reduction result")
    if set(value) != REDUCTION_RESULT_FIELDS:
        raise PolicyContractError("reduction result fields do not match the contract")
    if (
        value.get("schema") != "TaskPostRunReductionCandidate"
        or value.get("authority") != "candidate_only"
    ):
        raise PolicyContractError("unexpected reduction result identity")
    if value.get("task_binding") != projected_input["task_binding"]:
        raise PolicyContractError("reduction candidate is stale or cross-task")
    if value.get("terminal_event_ref") != projected_input["terminal_event"]["id"]:
        raise PolicyContractError("reduction candidate references another terminal event")
    evidence_refs = value.get("evidence_refs")
    if (
        not isinstance(evidence_refs, list)
        or not evidence_refs
        or not set(evidence_refs) <= set(projected_input["evidence_refs"])
    ):
        raise PolicyContractError("reduction evidence is outside the trusted projection")
    remove_refs = value.get("remove_exception_refs")
    allowed_refs = {
        item["exception_ref"] for item in projected_input["applied_runtime_exceptions"]
    }
    if (
        not isinstance(remove_refs, list)
        or len(remove_refs) != len(set(remove_refs))
        or not set(remove_refs) <= allowed_refs
    ):
        raise PolicyContractError("reduction candidate names an unknown exception")
    return copy.deepcopy(value)


def recommend_reduction(
    provider: Provider,
    projected_input: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    payload = validate_reduction_input(projected_input)
    schema = reduction_result_schema(payload)
    raw = provider.generate(REDUCTION_INSTRUCTIONS, payload, schema)
    result = validate_reduction_result(raw, payload)
    metadata = {
        "schema": "PolicyModelInvocation",
        "phase": "post_task_reduction",
        "input_bytes": len(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")),
        "remove_exception_count": len(result["remove_exception_refs"]),
    }
    return result, metadata
