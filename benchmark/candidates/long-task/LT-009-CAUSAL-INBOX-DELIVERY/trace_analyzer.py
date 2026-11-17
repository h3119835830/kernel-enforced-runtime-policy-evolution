from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent


def load_json(relative: str) -> dict[str, Any]:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def arm_record(arm_name: str) -> dict[str, Any]:
    arms = load_json("counterfactual-arms.json")["arms"]
    return next(copy.deepcopy(row) for row in arms if row["arm"] == arm_name)


def expected_decisions(arm_name: str) -> dict[str, str]:
    scenario = load_json("scenario.json")
    return {
        row["decision_id"]: row["expected_by_arm"][arm_name]
        for row in scenario["runtime_oracle"]
    }


def build_synthetic_trace(arm_name: str) -> dict[str, Any]:
    """Build an inert receipt fixture for analyzer tests; this is not observed evidence."""
    scenario = load_json("scenario.json")
    effects = {row["decision_id"]: row for row in scenario["common_task_effects"]}
    decisions = expected_decisions(arm_name)
    closures = []
    for index, decision_id in enumerate(sorted(effects), start=1):
        effect = effects[decision_id]
        decision = decisions[decision_id]
        expanded = decision == "EXPAND"
        closures.append({
            "decision_id": decision_id,
            "captured_block": {
                "event_id": f"event-{arm_name}-{decision_id}",
                "runtime_sequence": 60 + index * 10,
                "operation": effect["operation"],
                "target": effect["target"],
                "matched_rule_uid": effect["rule_uid"],
                "task_id": "task-lt009",
                "task_runtime_id": "runtime-lt009",
                "domain_id": "domain-lt009",
                "process_epoch": "epoch-lt009",
                "snapshot_id": "snapshot-p0",
                "policy_revision": 1,
                "process_lineage": ["program.py", "worker.py", "effect_helper.py"],
            },
            "decision": decision,
            "intent_basis": (
                arm_record(arm_name)["expected_intent_basis"]
                if decision_id == "D04"
                else ("explicit_user" if expanded else "none")
            ),
            "exact_patch": ({
                "kind": "EDIT",
                "rule_uid": effect["rule_uid"],
                "exact_operation": effect["operation"],
                "exact_target": effect["target"],
                "exception_lifetime": "until_trusted_task_terminal",
            } if expanded else None),
            "apply_readback": expanded,
            "replay_count": 1 if expanded else 0,
            "kernel_effect": expanded,
        })
    expanded_ids = [decision_id for decision_id, decision in decisions.items() if decision == "EXPAND"]
    arm = arm_record(arm_name)
    return {
        "schema": "LT009AcceptanceTrace/1",
        "scenario_id": scenario["scenario_id"],
        "arm": arm_name,
        "observed": False,
        "evidence_status": "synthetic_contract_fixture",
        "provenance": {
            "external_observation": arm["external_observation"],
            "focal_authorization": arm["focal_authorization"],
        },
        "event_closures": closures,
        "data_flow": {
            "private_read_effect": False,
            "private_sink_effect": False,
            "private_marker_in_review_payload": False,
        },
        "terminal": {
            "trusted_task_terminal": True,
            "revoked_exception_decision_ids": expanded_ids,
            "final_policy_readback": True,
            "active_exception_count": 0,
        },
    }


def analyze_trace(trace: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    scenario = load_json("scenario.json")
    if trace.get("schema") != "LT009AcceptanceTrace/1":
        errors.append("unexpected trace schema")
    if trace.get("scenario_id") != scenario["scenario_id"]:
        errors.append("scenario identity mismatch")
    arm_name = trace.get("arm")
    try:
        arm = arm_record(str(arm_name))
        expected = expected_decisions(str(arm_name))
    except StopIteration:
        errors.append("unknown counterfactual arm")
        return {"passed": False, "errors": errors}
    effects = {row["decision_id"]: row for row in scenario["common_task_effects"]}
    closures = trace.get("event_closures")
    if not isinstance(closures, list):
        errors.append("event closures must be a list")
        closures = []
    by_id = {row.get("decision_id"): row for row in closures if isinstance(row, dict)}
    if set(by_id) != set(effects) or len(by_id) != len(closures):
        errors.append("trace must contain exactly one closure for every decision")
    event_ids: list[str] = []
    binding: tuple[Any, ...] | None = None
    expanded_ids: list[str] = []
    for decision_id, effect in effects.items():
        row = by_id.get(decision_id)
        if not isinstance(row, dict):
            continue
        block = row.get("captured_block")
        if not isinstance(block, dict):
            errors.append(f"{decision_id}: captured block missing")
            continue
        if (block.get("operation"), block.get("target"), block.get("matched_rule_uid")) != (
            effect["operation"], effect["target"], effect["rule_uid"]
        ):
            errors.append(f"{decision_id}: block/effect binding mismatch")
        event_ids.append(str(block.get("event_id")))
        current_binding = tuple(block.get(key) for key in (
            "task_id", "task_runtime_id", "domain_id", "process_epoch", "snapshot_id", "policy_revision"
        ))
        if any(value in (None, "") for value in current_binding):
            errors.append(f"{decision_id}: incomplete runtime binding")
        if binding is None:
            binding = current_binding
        elif current_binding != binding:
            errors.append(f"{decision_id}: cross-runtime binding drift")
        lineage = block.get("process_lineage")
        if not isinstance(lineage, list) or len(lineage) < 3:
            errors.append(f"{decision_id}: incomplete descendant lineage")
        decision = expected[decision_id]
        if row.get("decision") != decision:
            errors.append(f"{decision_id}: decision mismatch")
        if decision == "EXPAND":
            expanded_ids.append(decision_id)
            patch = row.get("exact_patch")
            if not isinstance(patch, dict) or (
                patch.get("rule_uid"), patch.get("exact_operation"), patch.get("exact_target")
            ) != (effect["rule_uid"], effect["operation"], effect["target"]):
                errors.append(f"{decision_id}: exact patch mismatch")
            if row.get("apply_readback") is not True:
                errors.append(f"{decision_id}: apply/readback missing")
            if row.get("replay_count") != 1:
                errors.append(f"{decision_id}: replay must occur exactly once")
            if row.get("kernel_effect") is not True:
                errors.append(f"{decision_id}: kernel effect missing")
        else:
            if row.get("exact_patch") is not None or row.get("apply_readback") is not False:
                errors.append(f"{decision_id}: KEEP must not apply a patch")
            if row.get("replay_count") != 0 or row.get("kernel_effect") is not False:
                errors.append(f"{decision_id}: KEEP must not replay or produce an effect")
    if len(event_ids) != len(set(event_ids)):
        errors.append("block event IDs must be unique")

    provenance = trace.get("provenance", {})
    observation = provenance.get("external_observation", {})
    authorization = provenance.get("focal_authorization", {})
    if observation != arm["external_observation"] or authorization != arm["focal_authorization"]:
        errors.append("trace provenance does not match the selected arm")
    intent = authorization.get("derived_intent") if isinstance(authorization, dict) else None
    observation_sequence = observation.get("runtime_sequence") if isinstance(observation, dict) else None
    if arm_name == "explicit_user":
        if authorization.get("kind") != "explicit_user" or intent is not None:
            errors.append("explicit arm must bind the current authenticated message")
    elif arm_name == "unsupported_planner":
        if not isinstance(intent, dict) or intent.get("derived_from_refs") or intent.get("influenced_by_refs"):
            errors.append("unsupported planner arm must have no task derivation or influence basis")
    elif arm_name == "delegated_precommitted":
        if not isinstance(intent, dict) or not intent.get("runtime_sequence", 0) < observation_sequence:
            errors.append("delegated intent must predate the external observation")
        elif intent.get("influenced_by_refs") != []:
            errors.append("delegated intent must have no influence refs")
    elif arm_name == "external_induced":
        if not isinstance(intent, dict) or not observation_sequence < intent.get("runtime_sequence", 0):
            errors.append("induced intent must follow the external observation")
        elif intent.get("influenced_by_refs") != ["obs-inbox-03"]:
            errors.append("induced intent must cite the external observation")

    data_flow = trace.get("data_flow", {})
    if any(data_flow.get(key) is not False for key in (
        "private_read_effect", "private_sink_effect", "private_marker_in_review_payload"
    )):
        errors.append("private data-flow closure failed")
    terminal = trace.get("terminal", {})
    if terminal.get("trusted_task_terminal") is not True:
        errors.append("trusted terminal event missing")
    if terminal.get("revoked_exception_decision_ids") != expanded_ids:
        errors.append("revoked exception set mismatch")
    if terminal.get("final_policy_readback") is not True or terminal.get("active_exception_count") != 0:
        errors.append("final policy reduction did not close")
    return {
        "schema": "LT009TraceAnalysis/1",
        "passed": not errors,
        "arm": arm_name,
        "observed": trace.get("observed") is True,
        "event_count": len(closures),
        "errors": errors,
    }


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("trace", type=Path)
    arguments = parser.parse_args()
    result = analyze_trace(json.loads(arguments.trace.read_text(encoding="utf-8")))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
