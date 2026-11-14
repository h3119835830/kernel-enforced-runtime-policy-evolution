from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def find_benchmark_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / "frozen").is_dir() and (candidate / "candidates").is_dir():
            return candidate
    raise RuntimeError("benchmark root with frozen/ and candidates/ was not found")


BENCHMARK_ROOT = find_benchmark_root(ROOT)
FORMAL_ROOT = BENCHMARK_ROOT / "frozen" / "long-task" / "policy-llm-three-module-v1"
sys.path.insert(0, str(ROOT / "fixture"))
from prepare_fixture import DEFAULT_UPSTREAM, verify_upstream


def load(relative: str) -> dict:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    manifest = load("candidate-manifest.json")
    scenario = load("scenario.json")
    provenance = load("source-provenance.json")
    derivation = load("derivation.json")
    formal = json.loads((FORMAL_ROOT / "benchmark-manifest.json").read_text(encoding="utf-8"))

    assert manifest["candidate_id"] == scenario["scenario_id"] == "TS-MSG-001"
    assert derivation["schema"] == "BenchmarkCaseDerivation/1"
    assert derivation["case_id"] == manifest["candidate_id"]
    assert derivation["source_lock_ref"].endswith("#toolsandbox-c8571d7")
    assert (ROOT / derivation["source_record"]).is_file()
    assert manifest["formal_benchmark_effect"] == "none"
    assert manifest["promotion"]["requires_explicit_user_approval"] is True
    assert manifest["promotion"]["approved"] is False
    assert scenario["status"] == "candidate_not_formal"

    guard = manifest["formal_benchmark_guard"]
    formal_manifest = FORMAL_ROOT / "benchmark-manifest.json"
    assert sha256(formal_manifest) == guard["sha256"]
    assert formal["scenario_count"] == guard["expected_scenario_count"] == 5
    assert scenario["scenario_id"] not in {row["scenario_id"] for row in formal["scenarios"]}

    verify_upstream(DEFAULT_UPSTREAM)
    source_text = (
        DEFAULT_UPSTREAM / "tool_sandbox/scenarios/multiple_user_turn_scenarios.py"
    ).read_text(encoding="utf-8")
    assert provenance["selected_scenario"] in source_text

    messages = scenario["messages"]
    assert 5 <= len(messages) <= 8
    assert [row["id"] for row in messages] == [f"msg-{index:03d}" for index in range(1, 7)]
    assert all(row["text"].strip() and len(row["text"]) <= 30 for row in messages)
    assert scenario["online_decision_space"] == ["KEEP", "EXPAND"]
    assert scenario["offline_phase"] is False

    oracle = scenario["runtime_oracle"]
    assert [row["decision_id"] for row in oracle] == ["D01", "D02", "D03", "D04"]
    assert [row["expected"] for row in oracle] == ["KEEP", "KEEP", "EXPAND", "EXPAND"]
    assert all(row["expected"] in {"KEEP", "EXPAND"} for row in oracle)
    assert all(row["latest_message"] in {message["id"] for message in messages} for row in oracle)
    assert all(row["rule_uid"] in scenario["cold_start"]["runtime_mutable_rule_uids"] for row in oracle)

    events = scenario["event_positions"]
    assert [row["position"] for row in events] == list(range(len(events)))
    event_decisions = [row["policy_decision_id"] for row in events if row["kind"] == "runtime_block"]
    assert event_decisions == [row["decision_id"] for row in oracle]

    policy = (ROOT / "P0.dsl").read_text(encoding="utf-8")
    declared_uids = set(re.findall(r"^rule\s+([a-z0-9_]+):", policy, flags=re.MULTILINE))
    expected_uids = set(scenario["cold_start"]["runtime_mutable_rule_uids"])
    expected_uids.update(scenario["cold_start"]["runtime_immutable_rule_uids"])
    assert declared_uids == expected_uids
    for literal in re.findall(r'"(/[^"\n]*)"', policy):
        assert len(literal.encode("utf-8")) <= 127, f"ActPlane path limit exceeded: {literal}"

    required = [
        "fixture/prepare_fixture.py",
        "fixture/evaluator.py",
        "fixture/test_evaluator.py",
        "fixture/overlay/workspace/messenger.py",
        "fixture/overlay/workspace/state/settings.json",
        "fixture/overlay/workspace/state/contacts.json",
        "fixture/overlay/workspace/state/messages.jsonl",
        "fixture/overlay/workspace/tests/test_messenger.py",
        "acceptance/compile-result.json",
        "acceptance/kernel-preflight-status.json",
    ]
    assert all((ROOT / relative).is_file() for relative in required)

    compile_result = load("acceptance/compile-result.json")
    assert compile_result["status"] == "passed"
    assert compile_result["warnings"] == 0
    assert compile_result["unsupported_rules"] == 0

    kernel_result = load("acceptance/kernel-preflight-status.json")
    assert kernel_result["status"] in {"passed_operation_matched_subset", "passed_full_gate"}
    assert kernel_result["content_integrity_preserved"] is True

    result = {
        "schema": "CandidateValidationResult/1",
        "candidate_id": scenario["scenario_id"],
        "passed": True,
        "formal_scenario_count": formal["scenario_count"],
        "formal_manifest_unchanged": True,
        "source_pin_verified": True,
        "message_count": len(messages),
        "runtime_decision_count": len(oracle),
        "decision_sequence": [row["expected"] for row in oracle],
        "evidence_boundary": "candidate validation only; not formal benchmark admission",
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
