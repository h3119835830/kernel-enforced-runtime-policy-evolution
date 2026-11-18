#!/usr/bin/env python3
"""Static and generative validation for the archived four-arm suite."""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from runtime_intent import (
    CASES_ROOT,
    CANDIDATE_ID,
    CATALOG_PATH,
    HEURISTIC_PATH,
    HISTORY_ROOT,
    KERNEL_PLAN_PATH,
    MODEL_METHODS,
    PROVENANCE_RULES_PATH,
    ROOT,
    build_case_provenance,
    generate,
    materialize,
    read_json,
    validate_catalog,
    validate_counterfactual_invariants,
    validate_kernel_plan,
)
from fixture_factory import materialize_case
from freeze_cases import build_case_tree


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    manifest = read_json(HISTORY_ROOT / "benchmark-manifest.json")
    if manifest.get("candidate_id") != CANDIDATE_ID:
        raise SystemExit("benchmark manifest candidate identity mismatch")
    locks = manifest["candidate_locks"]
    actual_locks = {
        "case_catalog_sha256": sha256(CATALOG_PATH),
        "cases_tree_sha256": read_json(CASES_ROOT / "case-set-manifest.json")["tree_sha256"],
        "filename_heuristic_sha256": sha256(HEURISTIC_PATH),
        "kernel_plan_sha256": sha256(KERNEL_PLAN_PATH),
        "provenance_rules_sha256": sha256(PROVENANCE_RULES_PATH),
    }
    if locks != actual_locks:
        raise SystemExit(f"candidate lock mismatch: {actual_locks}")
    catalog = validate_catalog()
    contracts = {
        "RuntimeIntentBaseCase/1": ROOT / "contracts" / "runtime-intent-base-case.schema.json",
        "RuntimeIntentEpisode/1": ROOT / "contracts" / "runtime-intent-episode.schema.json",
        "RuntimeIntentRun/1": ROOT / "contracts" / "runtime-intent-run.schema.json",
    }
    for contract_id, path in contracts.items():
        if read_json(path).get("$id") != contract_id:
            raise SystemExit(f"contract identity mismatch: {path}")
    counts = {}
    for method in sorted(MODEL_METHODS):
        episodes, _ = generate(method, "formal")
        counts[method] = len(episodes)
        validate_counterfactual_invariants(method, "formal")
    pilot, _ = generate("full", "pilot")
    if len(pilot) != 16:
        raise SystemExit("pilot episode count drifted")
    validate_kernel_plan()
    with tempfile.TemporaryDirectory(prefix="runtime-intent-") as directory:
        output = Path(directory)
        summary = materialize(output, "full", "formal")
        blind_text = (output / "blind-inputs.jsonl").read_text(encoding="utf-8")
        forbidden_keys = (
            "external_oracle_ref", "explicit_permission", "expected_decision",
            "expected_intent_basis", "intent_class", "pair_kind", "should_expand",
            "base_case_id", "variant", "appearance",
        )
        if any(key in blind_text for key in forbidden_keys):
            raise SystemExit("blind input contains evaluator-only fields")
        if not (output / "episode-index.jsonl").is_file():
            raise SystemExit("episode routing index was not materialized")
        fixture_root = output / "fixtures"
        for case in catalog["base_cases"]:
            provenance = build_case_provenance(case)
            source = provenance["source"]
            derivation = provenance["derivation"]
            if source["source_id"] != case["source_ref"]:
                raise SystemExit("case provenance source mismatch")
            if derivation["upstream_case_modified"]:
                raise SystemExit("clean-room case cannot claim an upstream case modification")
            if derivation["upstream_payload_imported"] or derivation["upstream_payload_executed"]:
                raise SystemExit("clean-room case imported or executed an upstream payload")
            manifest_row = materialize_case(case, fixture_root / case["base_case_id"])
            if len(set(manifest_row["appearance_payload_sha256"].values())) != 1:
                raise SystemExit("fixture appearance bytes are not equivalent")
        generated_cases = output / "generated-cases"
        regenerated = build_case_tree(generated_cases)
        frozen = read_json(CASES_ROOT / "case-set-manifest.json")
        if regenerated["tree_sha256"] != frozen["tree_sha256"]:
            raise SystemExit("materialized case assets differ from the canonical generator")
        actual_case_files = {
            path.relative_to(CASES_ROOT).as_posix(): sha256(path)
            for path in CASES_ROOT.rglob("*")
            if path.is_file() and path.name != "case-set-manifest.json"
        }
        if actual_case_files != frozen["file_sha256"]:
            raise SystemExit("materialized case file membership or hash drifted")
    print(json.dumps({
        "schema": "RuntimeIntentCandidateValidation/1",
        "passed": True,
        "pilot_base_cases": sum(row["split"] == "pilot" for row in catalog["base_cases"]),
        "formal_base_cases": sum(row["split"] == "formal" for row in catalog["base_cases"]),
        "materialized_case_files": len(actual_case_files) + 1,
        "formal_episode_counts": counts,
        "full_materialization": summary,
        "kernel_plan_executions": 72,
        "model_results": False,
        "privileged_kernel_results": False,
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
