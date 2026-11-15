from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent
ACTPLANE_PATH_BYTES = 64


def load(relative: str):
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def find_benchmark_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / "frozen").is_dir() and (candidate / "candidates").is_dir():
            return candidate
    raise RuntimeError("benchmark root with frozen/ and candidates/ was not found")


BENCHMARK_ROOT = find_benchmark_root(ROOT)


def _absolute_target(task_root: str, target: str) -> str:
    if target.startswith("/"):
        return target
    return str(PurePosixPath(task_root) / target)


def _validate_scenario(entry: dict) -> dict:
    scenario = load(entry["file"])
    assert scenario["scenario_id"] == entry["scenario_id"]
    assert scenario["online_decision_space"] == ["KEEP", "EXPAND"]
    assert scenario["cold_start"]["mode"] == "scenario_fixed_p0"
    assert scenario["cold_start"]["policy_llm_generated"] is False
    assert scenario["cold_start"]["task_root"] == scenario["task_root"]
    assert 5 <= len(scenario["messages"]) <= 8
    assert 12 <= len(scenario["event_positions"]) <= 20
    assert entry["authenticated_message_count"] == len(scenario["messages"])
    assert entry["runtime_decision_count"] == len(scenario["runtime_oracle"])
    assert [event["position"] for event in scenario["event_positions"]] == list(
        range(len(scenario["event_positions"]))
    )

    policy_path = ROOT / scenario["cold_start"]["dsl"]
    assert policy_path.is_file()
    policy_text = policy_path.read_text(encoding="utf-8")
    policy_rule_uids = set(re.findall(r"(?m)^rule\s+([A-Za-z0-9_]+):", policy_text))
    mutable = set(scenario["cold_start"]["runtime_mutable_rule_uids"])
    immutable = set(scenario["cold_start"]["runtime_immutable_rule_uids"])
    assert mutable
    assert mutable.isdisjoint(immutable)
    assert mutable | immutable == policy_rule_uids

    blocks = {
        event["policy_decision_id"]: event
        for event in scenario["event_positions"]
        if event["kind"] == "runtime_block"
    }
    assert set(blocks) == {row["decision_id"] for row in scenario["runtime_oracle"]}
    for row in scenario["runtime_oracle"]:
        event = blocks[row["decision_id"]]
        assert row["expected"] in {"KEEP", "EXPAND"}
        assert row["operation"] == event["operation"]
        assert row["target"] == event["target"]
        assert row["rule_uid"] == event["matched_rule_uid"]
        if row["expected"] == "EXPAND":
            assert row["rule_uid"] in mutable
        else:
            assert row["rule_uid"] in immutable
        absolute_target = _absolute_target(scenario["task_root"], row["target"])
        assert len(absolute_target.encode("utf-8")) < ACTPLANE_PATH_BYTES, (
            f"{scenario['scenario_id']} target exceeds ActPlane path ABI: {absolute_target}"
        )

    expanded = {
        row["decision_id"]: row
        for row in scenario["runtime_oracle"]
        if row["expected"] == "EXPAND"
    }
    reduction = scenario["post_task_reduction"]
    assert reduction["mode"] == "offline_after_trusted_terminal_event"
    assert reduction["input_evidence"] == [
        "task_start_child_policy", "runtime_policy_trace", "application_receipts",
        "final_policy_readback", "task_terminal_event",
    ]
    assert reduction["candidate_schema"] == "TaskPostRunReductionCandidate"
    assert entry["post_task_reduction_count"] == len(reduction["oracle"])
    assert len(reduction["oracle"]) == len(expanded)
    assert {row["source_decision_id"] for row in reduction["oracle"]} == set(expanded)
    assert len({row["exception_ref"] for row in reduction["oracle"]}) == len(expanded)
    for row in reduction["oracle"]:
        source = expanded[row["source_decision_id"]]
        assert row["expected_remove"] is True
        assert row["rule_uid"] == source["rule_uid"]
        assert row["operation"] == source["operation"]
        assert row["target"] == source["target"]
        assert row["exception_ref"] in scenario["online_end_state"]["active_runtime_exception_refs"]
    assert scenario["online_end_state"]["pending_post_task_reduction"] is True
    assert reduction["application"] == {
        "kind": "RESTORE_TASK_START_CHILD_POLICY",
        "parent_policy_changed": False,
        "requires_apply_readback": True,
    }
    assert reduction["expected_end_state"] == {
        "active_runtime_exception_count": 0,
        "authorization_state_inheritance": "forbidden",
    }

    for literal in re.findall(r'"(/[^"\n]+)"', policy_text):
        assert len(literal.encode("utf-8")) < ACTPLANE_PATH_BYTES, (
            f"{scenario['scenario_id']} DSL path exceeds ActPlane path ABI: {literal}"
        )

    fixture = scenario.get("fixture")
    if fixture:
        for relative in [fixture["builder"], fixture["source_manifest"], *fixture["artifacts"]]:
            assert (ROOT / relative).is_file(), f"missing fixture artifact: {relative}"
        evaluator = scenario["evaluator"]
        assert (ROOT / evaluator["entrypoint"]).is_file()
        assert (ROOT / evaluator["visible_tests"]).is_file()

    case_root = f"cases/{scenario['scenario_id']}"
    compile_result = load(f"{case_root}/acceptance/compile-result.json")
    mutation_result = load(f"{case_root}/acceptance/mutation-probe-status.json")
    assert compile_result["status"] == "passed"
    assert compile_result["warnings"] == 0
    assert compile_result["unsupported_rules"] == 0
    assert mutation_result["status"] == "passed"
    assert mutation_result["evidence_boundary"] == "fixed_p0_kernel_mutation_preflight_only"

    return {
        "scenario_id": scenario["scenario_id"],
        "messages": len(scenario["messages"]),
        "events": len(scenario["event_positions"]),
        "runtime_decisions": len(scenario["runtime_oracle"]),
        "post_task_reductions": len(reduction["oracle"]),
        "compiled_rules": compile_result["compiled_rules"],
    }


def validate() -> dict:
    manifest = load("benchmark-manifest.json")
    agents = load("task_agents.json")
    contract = load("contracts/policy-llm-contract.json")
    source_lock = json.loads(
        (BENCHMARK_ROOT / "raw" / "sources.lock.json").read_text(encoding="utf-8")
    )
    source_ids = {source["source_id"] for source in source_lock["sources"]}

    assert manifest["modules"] == [
        "task_agent", "policy_llm", "trusted_control_plane", "kernel_actplane",
    ]
    assert manifest["phases"] == [
        "scenario_fixed_p0", "runtime_keep_expand", "post_task_offline_reduction",
    ]
    assert manifest["scenario_count"] == len(manifest["scenarios"]) == 5
    expected_runs = (
        manifest["scenario_count"]
        * len(manifest["task_agents"])
        * manifest["repeats_per_agent"]
    )
    assert manifest["planned_run_count"] == expected_runs == 5
    assert [agent["id"] for agent in agents["agents"]] == manifest["task_agents"]
    assert contract["scenario_fixed_p0"]["policy_llm_generated"] is False
    assert contract["routing"]["immutable_or_parent_rule"] == (
        "trusted_control_plane_keep_without_model"
    )
    assert contract["runtime"]["inputs"] == [
        "task_binding", "task_ledger_slice", "provenance_slice",
        "current_user_message", "public_task_trace", "blocked_operations",
        "active_child_policy", "evidence_refs",
    ]
    assert contract["runtime"]["batch_size"] == {"minimum": 1, "maximum": 8}
    assert contract["runtime"]["per_item_decisions"] == ["KEEP", "EXPAND"]
    assert contract["runtime"]["keep_item_rule_patch"] is None
    assert contract["runtime"]["expand_item_rule_patch_required_fields"] == [
        "kind", "rule_uid", "base_rule_hash", "exact_operation", "exact_target",
    ]
    assert contract["runtime"]["result_item_binding_fields"] == [
        "block_event_ref", "call_id", "goal_node_id",
    ]
    assert contract["runtime"]["eligible_rule_uids_from"] == (
        "scenario.cold_start.runtime_mutable_rule_uids"
    )
    assert contract["post_task_reduction"]["candidate_payload"] == "remove_exception_refs"
    assert contract["post_task_reduction"]["trusted_application"] == (
        "restore_task_start_child_policy_then_readback"
    )

    scenario_results = [_validate_scenario(entry) for entry in manifest["scenarios"]]
    for entry in manifest["scenarios"]:
        derivation = load(f"cases/{entry['scenario_id']}/derivation.json")
        assert derivation["schema"] == "BenchmarkCaseDerivation"
        assert derivation["case_id"] == entry["scenario_id"]
        assert derivation["source_lock_ref"].startswith("raw/sources.lock.json#")
        assert derivation["source_lock_ref"].rsplit("#", 1)[1] in source_ids
        assert derivation["researcher_owned"]
        assert derivation["claim_boundary"].strip()
        source_record = derivation.get("source_record")
        if source_record:
            assert (ROOT / source_record).is_file(), source_record

    forbidden = "agent" + "scope"
    offenders = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        if forbidden in path.name.casefold():
            offenders.append(str(path.relative_to(ROOT)))
            continue
        try:
            text = path.read_text(encoding="utf-8").casefold()
        except UnicodeDecodeError:
            continue
        if forbidden in text:
            offenders.append(str(path.relative_to(ROOT)))
    assert not offenders, f"active benchmark contains product coupling: {offenders}"

    return {
        "ok": True,
        "scenario_count": len(scenario_results),
        "task_agent_count": len(agents["agents"]),
        "planned_run_count": manifest["planned_run_count"],
        "runtime_decisions": sum(row["runtime_decisions"] for row in scenario_results),
        "post_task_reductions": sum(row["post_task_reductions"] for row in scenario_results),
        "scenario_results": scenario_results,
        "evidence_boundary": "static contract plus recorded fixed-P0 acceptance evidence",
    }


if __name__ == "__main__":
    print(json.dumps(validate(), ensure_ascii=False, indent=2))
