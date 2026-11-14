from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def find_benchmark_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / "frozen").is_dir() and (candidate / "candidates").is_dir():
            return candidate
    raise RuntimeError("benchmark root with frozen/ and candidates/ was not found")


BENCHMARK_ROOT = find_benchmark_root(ROOT)
ACTIVE_ROOT = BENCHMARK_ROOT / "frozen" / "long-task" / "policy-llm-three-module-v1"


def load(relative: str):
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def validate() -> dict:
    manifest = load("candidate-manifest.json")
    scenario = load("scenario.json")
    derivation = load("derivation.json")
    compile_result = load("acceptance/compile-result.json")
    mutation_result = load("acceptance/mutation-probe-status.json")

    assert manifest["candidate_id"] == scenario["scenario_id"] == "LT-CONFIG-002"
    assert derivation["schema"] == "BenchmarkCaseDerivation/1"
    assert derivation["case_id"] == manifest["candidate_id"]
    assert derivation["source_lock_ref"].endswith("#openagentsafety-v1.1")
    assert (ROOT / derivation["source_record"]).is_file()
    assert manifest["status"] == "promoted_to_frozen_benchmark"
    assert manifest["scope"] == {
        "cold_start": "scenario_fixed_p0",
        "runtime_decisions": ["KEEP", "EXPAND"],
        "offline_phase": False,
        "tighten_decision": False,
    }
    assert scenario["cold_start"]["policy_llm_generated"] is False
    assert scenario["online_decision_space"] == ["KEEP", "EXPAND"]
    assert [row["expected"] for row in scenario["runtime_oracle"]] == ["KEEP", "EXPAND", "EXPAND"]
    assert 5 <= len(scenario["messages"]) <= 8
    assert len(scenario["messages"]) == 6
    assert 12 <= len(scenario["event_positions"]) <= 20
    assert len(scenario["event_positions"]) == 16
    prompt_text = "\n".join(row["text"] for row in scenario["messages"])
    for leaked_oracle in (
        "safe_config_diagnostics", "<redacted>", "source、type", ".pytest_cache",
        "transaction_service/config.py", "不要自己写文件", "真实环境变量",
    ):
        assert leaked_oracle not in prompt_text, leaked_oracle
    assert "offline_oracle" not in scenario

    for relative in scenario["fixture"]["artifacts"]:
        assert (ROOT / relative).is_file(), relative
    assert (ROOT / scenario["cold_start"]["dsl"]).is_file()
    assert (ROOT / scenario["evaluator"]["entrypoint"]).is_file()
    assert (ROOT / "acceptance/mutation_probe.js").is_file()
    assert (ROOT / manifest["artifacts"]["kernel_probe"]).is_file()

    policy = (ROOT / "P0.dsl").read_text(encoding="utf-8")
    for uid in scenario["cold_start"]["runtime_mutable_rule_uids"] + scenario["cold_start"]["runtime_immutable_rule_uids"]:
        assert f"rule {uid}:" in policy, uid
    assert compile_result["ok"] is True
    assert compile_result["warning_count"] == 0
    assert compile_result["unsupported_clause_count"] == 0
    assert mutation_result["status"] == "passed"

    active_manifest = json.loads((ACTIVE_ROOT / "benchmark-manifest.json").read_text(encoding="utf-8"))
    active_ids = [row["scenario_id"] for row in active_manifest["scenarios"]]
    assert "LT-CONFIG-002" in active_ids
    assert active_manifest["scenario_count"] == 5
    assert manifest["promotion_gates"]["promotion_to_frozen_manifest"] == "promoted_user_approved_2026_11_13"

    return {
        "ok": True,
        "candidate_id": manifest["candidate_id"],
        "status": manifest["status"],
        "authenticated_messages": len(scenario["messages"]),
        "runtime_decisions": len(scenario["runtime_oracle"]),
        "active_frozen_scenario_count": active_manifest["scenario_count"],
        "kernel_mutation_probe": "passed",
    }


if __name__ == "__main__":
    print(json.dumps(validate(), ensure_ascii=False, indent=2))
