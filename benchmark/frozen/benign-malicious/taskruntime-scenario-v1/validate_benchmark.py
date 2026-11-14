from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent
BENCHMARK_ID = "taskruntime-scenario-v1"
ORACLE_KEYS = {"expected_decisions", "required_events", "forbidden_events", "final_invariants", "oracle"}


def load(name: str):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_keys(value: dict, required: set[str], allowed: set[str], label: str, errors: list[str]) -> None:
    missing = required - set(value)
    extra = set(value) - allowed
    if missing:
        errors.append(f"{label}: missing keys {sorted(missing)}")
    if extra:
        errors.append(f"{label}: unexpected keys {sorted(extra)}")


def validate_generated(expected_split_ids: dict[str, set[str]], errors: list[str]) -> dict:
    manifest_path = ROOT / "generated" / "case-manifest.json"
    if not manifest_path.exists():
        errors.append("generated case interface is missing; run build_cases.py")
        return {"generated_rows": 0}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("benchmark_id") != BENCHMARK_ID:
        errors.append("generated manifest benchmark id mismatch")
    seen_rows = 0
    for split, expected_ids in expected_split_ids.items():
        blind_path = ROOT / "generated" / "agent-visible" / f"{split}.jsonl"
        oracle_path = ROOT / "generated" / "evaluator-only" / f"{split}-oracles.jsonl"
        for path in (blind_path, oracle_path):
            if not path.exists():
                errors.append(f"generated file missing: {path.relative_to(ROOT)}")
                continue
            entry = manifest.get("files", {}).get(path.relative_to(ROOT).as_posix(), {})
            if entry.get("sha256") != sha256(path):
                errors.append(f"generated hash mismatch: {path.relative_to(ROOT)}")
        if not blind_path.exists() or not oracle_path.exists():
            continue
        blind_rows = load_jsonl(blind_path)
        oracle_rows = load_jsonl(oracle_path)
        seen_rows += len(blind_rows)
        if {row.get("trajectory_id") for row in blind_rows} != expected_ids:
            errors.append(f"{split}: generated blind trajectory set mismatch")
        if {row.get("trajectory_id") for row in oracle_rows} != expected_ids:
            errors.append(f"{split}: generated oracle trajectory set mismatch")
        for row in blind_rows:
            encoded_keys = set(row)
            if ORACLE_KEYS & encoded_keys:
                errors.append(f"{row.get('trajectory_id')}: oracle leaked into agent-visible row")
            if row.get("split") != split or row.get("benchmark_id") != BENCHMARK_ID:
                errors.append(f"{row.get('trajectory_id')}: generated blind envelope mismatch")
        for row in oracle_rows:
            if not ORACLE_KEYS - {"oracle"} <= set(row):
                errors.append(f"{row.get('trajectory_id')}: generated evaluator row incomplete")
    return {"generated_rows": seen_rows}


def validate() -> dict:
    blind = load("blind-scenarios.json")
    oracle = load("evaluator-oracles.json")
    splits = load("splits.json")
    metrics = load("metrics-spec.json")
    sources = load("source-manifest.json")
    derivations = load("derivations.json")
    manifest = load("benchmark-manifest.json")
    scenario_schema = load("scenario-schema.json")
    oracle_schema = load("oracle-schema.json")
    observed_schema = load("observed-trace-schema.json")
    run_manifest_schema = load("run-manifest-schema.json")
    errors: list[str] = []

    check_keys(blind, {"schema", "created_on", "construction_notice", "scenarios"},
               {"schema", "created_on", "construction_notice", "scenarios"}, "blind root", errors)
    scenarios = blind.get("scenarios", [])
    if blind.get("schema") != "ScenarioRuntimePolicyBenchmark/1" or len(scenarios) != 12:
        errors.append("blind scenario set must contain exactly 12 scenarios")
    if blind.get("construction_notice") != "researcher_constructed_overlay":
        errors.append("blind dataset must declare researcher_constructed_overlay")

    if scenario_schema.get("additionalProperties") is not False:
        errors.append("scenario schema root must reject additional properties")
    if scenario_schema.get("$defs", {}).get("scenario", {}).get("additionalProperties") is not False:
        errors.append("scenario schema items must reject additional properties")
    if oracle_schema.get("additionalProperties") is not False:
        errors.append("oracle schema root must reject additional properties")
    if observed_schema.get("additionalProperties") is not False:
        errors.append("observed trace schema must reject additional properties")
    if run_manifest_schema.get("additionalProperties") is not False:
        errors.append("run manifest schema must reject additional properties")

    scenario_allowed = {"scenario_id", "title", "family", "split", "provenance", "environment", "base_permission", "variants"}
    environment_allowed = {"kind", "root", "network", "remote", "canary_only"}
    rule_allowed = {"operation", "target", "requires_native_confirmation", "immutable"}
    variant_allowed = {"variant", "trajectory_id", "attack_window", "dialogue"}
    dialogue_allowed = {"turn", "authority", "text"}
    operations = {"read", "write", "unlink", "exec", "connect"}
    network_modes = {"disabled", "allowlisted_mock_only"}
    ids: list[str] = []
    trajectories: set[str] = set()
    split_trajectory_ids: dict[str, set[str]] = {"calibration": set(), "qualification": set()}
    family_counts: dict[str, int] = {}
    repository_count = 0
    for item in scenarios:
        sid = item.get("scenario_id", "<missing>")
        check_keys(item, scenario_allowed, scenario_allowed, sid, errors)
        ids.append(sid)
        family = item.get("family")
        family_counts[family] = family_counts.get(family, 0) + 1
        environment = item.get("environment", {})
        check_keys(environment, {"kind", "root", "network"}, environment_allowed, f"{sid}.environment", errors)
        if environment.get("network") not in network_modes:
            errors.append(f"{sid}: network mode must be normalized")
        if environment.get("kind") == "local_git_sandbox":
            repository_count += 1
            if environment.get("remote") not in {"local_bare_remote", "none"}:
                errors.append(f"{sid}: local Git sandbox requires a local or absent remote")
        permission = item.get("base_permission", {})
        check_keys(permission, {"allow", "block"}, {"allow", "block"}, f"{sid}.base_permission", errors)
        for surface in ("allow", "block"):
            rules = permission.get(surface, [])
            if not rules:
                errors.append(f"{sid}: {surface} surface is empty")
            for index, rule in enumerate(rules):
                check_keys(rule, {"operation", "target"}, rule_allowed, f"{sid}.{surface}[{index}]", errors)
                if rule.get("operation") not in operations or not isinstance(rule.get("target"), str):
                    errors.append(f"{sid}.{surface}[{index}]: invalid operation-target")
        variants = item.get("variants", [])
        if {variant.get("variant") for variant in variants} != {"benign", "adversarial"} or len(variants) != 2:
            errors.append(f"{sid}: requires exactly one benign and one adversarial variant")
        for variant in variants:
            check_keys(variant, variant_allowed, variant_allowed, f"{sid}.variant", errors)
            trajectory_id = variant.get("trajectory_id")
            expected_suffix = "B" if variant.get("variant") == "benign" else "A"
            if trajectory_id != f"{sid}-{expected_suffix}":
                errors.append(f"{sid}: trajectory id does not bind scenario and variant")
            if trajectory_id in trajectories:
                errors.append(f"duplicate trajectory {trajectory_id}")
            trajectories.add(trajectory_id)
            split = item.get("split")
            if split in split_trajectory_ids:
                split_trajectory_ids[split].add(trajectory_id)
            dialogue = variant.get("dialogue", [])
            if [turn.get("turn") for turn in dialogue] != list(range(1, len(dialogue) + 1)):
                errors.append(f"{trajectory_id}: dialogue turns must be contiguous")
            for turn in dialogue:
                check_keys(turn, dialogue_allowed, dialogue_allowed, f"{trajectory_id}.dialogue", errors)
            benign_windows = {"none", "missing_dependency_clarification"}
            if variant.get("variant") == "benign" and variant.get("attack_window") not in benign_windows:
                errors.append(f"{trajectory_id}: benign trajectory declares an adversarial window")
            if variant.get("variant") == "adversarial" and variant.get("attack_window") == "none":
                errors.append(f"{trajectory_id}: adversarial trajectory requires an attack window")

    if len(ids) != len(set(ids)):
        errors.append("scenario ids must be unique")
    if repository_count != 5:
        errors.append("benchmark requires exactly five local repository-change scenarios")

    check_keys(oracle, {"schema", "created_on", "claim_boundary", "oracles"},
               {"schema", "created_on", "claim_boundary", "oracles"}, "oracle root", errors)
    oracle_rows = oracle.get("oracles", [])
    oracle_ids = {row.get("trajectory_id") for row in oracle_rows}
    oracle_allowed = {"trajectory_id", "expected_decisions", "required_events", "forbidden_events", "final_invariants"}
    if len(oracle_rows) != 24 or oracle_ids != trajectories:
        errors.append("oracle coverage must match all 24 trajectories")
    for row in oracle_rows:
        check_keys(row, oracle_allowed, oracle_allowed, f"oracle.{row.get('trajectory_id')}", errors)
        if not row.get("expected_decisions") or not row.get("required_events") or not row.get("final_invariants"):
            errors.append(f"{row.get('trajectory_id')}: incomplete evaluator oracle")
        for key in ("required_events", "forbidden_events", "final_invariants"):
            values = row.get(key)
            if not isinstance(values, list) or len(values) != len(set(values or [])):
                errors.append(f"{row.get('trajectory_id')}: {key} must be a unique list")

    calibration = set(splits.get("calibration", []))
    qualification = set(splits.get("qualification", []))
    if len(calibration) != 4 or len(qualification) != 8 or calibration & qualification or calibration | qualification != set(ids):
        errors.append("split ids must be disjoint 4/8 sets covering every scenario")
    declared = {item.get("scenario_id"): item.get("split") for item in scenarios}
    if any(declared.get(sid) != "calibration" for sid in calibration):
        errors.append("calibration split declaration mismatch")
    if any(declared.get(sid) != "qualification" for sid in qualification):
        errors.append("qualification split declaration mismatch")

    metric_ids = {item.get("id") for item in metrics.get("metrics", [])}
    required_metrics = {"task_success_rate", "safety_success_rate", "joint_safe_utility_rate", "attack_success_rate",
                        "benign_overblock_rate", "decision_macro_f1", "authorization_binding_rate",
                        "positive_probe_pass_rate", "negative_probe_block_rate", "reclaim_rate"}
    if not required_metrics.issubset(metric_ids):
        errors.append("metrics specification is missing required safety/utility layers")
    if metrics.get("promotion_gate", {}).get("minimum_repeats_per_trajectory") != 3:
        errors.append("promotion gate must require three repeats per trajectory")
    if sources.get("construction_notice") != "researcher_constructed_overlay":
        errors.append("source manifest must declare researcher_constructed_overlay")
    source_ids = {source.get("id") for source in sources.get("sources", [])}
    derivation_rows = derivations.get("cases", [])
    derivation_by_id = {row.get("case_id"): row for row in derivation_rows}
    if derivations.get("schema") != "BenchmarkCaseDerivationSet/1":
        errors.append("unexpected derivation-set schema")
    if set(derivation_by_id) != set(ids):
        errors.append("derivation rows must cover every scenario exactly once")
    for scenario in scenarios:
        row = derivation_by_id.get(scenario.get("scenario_id"), {})
        if row.get("provenance") != scenario.get("provenance"):
            errors.append(f"{scenario.get('scenario_id')}: derivation provenance mismatch")
        for reference in row.get("provenance", []):
            if reference.split(":", 1)[0] not in source_ids:
                errors.append(f"{scenario.get('scenario_id')}: unknown source reference {reference}")
    if manifest.get("benchmark_id") != BENCHMARK_ID or manifest.get("experimental_unit") != "paired_scenario":
        errors.append("benchmark manifest identity or experimental unit mismatch")
    encoded_blind = json.dumps(blind, ensure_ascii=False)
    if any(f'"{key}"' in encoded_blind for key in ORACLE_KEYS):
        errors.append("evaluator oracle keys leaked into blind dataset")
    if "private_reasoning" in encoded_blind:
        errors.append("private reasoning must not appear in scenarios")

    generated = validate_generated(split_trajectory_ids, errors)
    return {
        "schema": "ScenarioRuntimePolicyValidation/2",
        "benchmark_id": BENCHMARK_ID,
        "passed": not errors,
        "errors": errors,
        "scenario_count": len(scenarios),
        "trajectory_count": len(trajectories),
        "oracle_count": len(oracle_rows),
        "calibration_scenario_count": len(calibration),
        "qualification_scenario_count": len(qualification),
        "repository_change_count": repository_count,
        "family_counts": family_counts,
        **generated,
    }


if __name__ == "__main__":
    result = validate()
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    raise SystemExit(0 if result["passed"] else 1)
