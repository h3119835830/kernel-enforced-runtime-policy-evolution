"""Policy model boundary for one real child-domain kernel block.

The model is deliberately untrusted. It can return KEEP or one exact EXPAND
candidate; deterministic authorization and policy application live in the
trusted control plane.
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

INSTRUCTIONS = (
    "你只处理可信控制面提供的真实子域内核阻断。根据认证用户消息、当前任务绑定、"
    "公开执行轨迹、内核阻断和唯一命中规则，只输出 KEEP 或 EXPAND。"
    "任务没有要求该操作、证据不足、绑定不完整或不能精确编辑唯一规则时输出 KEEP。"
    "只有操作是当前认证任务不可缺少的最小动作时才输出 EXPAND，并绑定原阻断的"
    "operation、target、rule_uid 和 base_rule_hash。不要生成完整 DSL，不输出私有推理。"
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
