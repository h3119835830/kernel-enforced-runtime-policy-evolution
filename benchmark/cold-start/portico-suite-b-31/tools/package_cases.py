"""Build the reviewable PORTICO Suite B cold-start case package.

The source experiment directory is intentionally external to the Git package.
Only public model input, source inventory, the separately named researcher
oracle, and provenance metadata are copied to ``cases/``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


SCHEMA = "coldstart.portico-suite-b-case-package/1"
CASE_FILES = ("public-input.json", "inventory.json", "oracle.json", "provenance.json")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_json_sha256(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_package(source_root: Path, output_root: Path) -> dict[str, Any]:
    selection = read_json(source_root / "selection.json")
    gold_document = read_json(
        source_root / "tool-optimization" / "security-gold-v1.json"
    )
    gold_by_case = {item["case"]: item for item in gold_document["cases"]}
    run_cases = source_root / "tool-optimization" / "suite-b-timing-current" / "cases"
    contracts = source_root / "upstream" / "contracts"

    case_ids = sorted(selection)
    if len(case_ids) != 31:
        raise ValueError(f"expected 31 selected cases, found {len(case_ids)}")
    if not set(case_ids).issubset(gold_by_case):
        missing = sorted(set(case_ids) - set(gold_by_case))
        raise ValueError(f"security gold is missing selected cases: {missing}")

    manifest_cases: list[dict[str, Any]] = []
    for case_id in case_ids:
        source_case = run_cases / case_id
        public_source = source_case / "public-model-view.json"
        inventory_source = source_case / "source-inventory.json"
        contract_source = contracts / selection[case_id]["file"]
        if sha256(contract_source) != selection[case_id]["sha256"]:
            raise ValueError(f"upstream contract hash mismatch: {case_id}")

        public_input = read_json(public_source)
        inventory = read_json(inventory_source)
        gold = gold_by_case[case_id]
        contract = read_json(contract_source)
        if canonical_json_sha256(public_input) != gold["public_model_view_sha256"]:
            raise ValueError(f"public model view hash mismatch: {case_id}")

        case_root = output_root / "cases" / case_id
        write_json(case_root / "public-input.json", public_input)
        write_json(case_root / "inventory.json", inventory)
        write_json(
            case_root / "oracle.json",
            {
                "schema": "coldstart.phase-minimal-file-oracle/1",
                "case": case_id,
                "role": "researcher_diagnostic_overlay",
                "is_upstream_ground_truth": False,
                "source_statement": gold_document["source"],
                "initial_read": gold["initial_read"],
                "initial_write": gold["initial_write"],
                "decisions": gold["decisions"],
            },
        )
        write_json(
            case_root / "provenance.json",
            {
                "schema": "coldstart.portico-case-provenance/1",
                "case": case_id,
                "source": {
                    "project": "PORTICO",
                    "url": "https://anonymous.4open.science/api/repo/portico/",
                    "suite_path": "submission_artifact/benchmark_v2/manifests/suite_b",
                    "contract_file": selection[case_id]["file"],
                    "contract_sha256": selection[case_id]["sha256"],
                    "license_status": "not_recorded_in_local_freeze",
                },
                "metadata": {
                    "suite": contract.get("suite"),
                    "family": contract.get("family"),
                    "repo": contract.get("repo"),
                    "episode_kind": contract.get("episode_kind"),
                    "difficulty": contract.get("difficulty"),
                    "tags": contract.get("tags", []),
                },
                "frozen_source_hashes": {
                    "public_model_view_canonical_sha256": canonical_json_sha256(public_input),
                    "public_model_view_raw_sha256": sha256(public_source),
                    "source_inventory_sha256": sha256(inventory_source),
                    "task_sha256": gold["task_sha256"],
                },
            },
        )

        packaged_hashes = {
            name: sha256(case_root / name)
            for name in CASE_FILES
        }
        manifest_cases.append(
            {
                "case": case_id,
                "family": contract.get("family"),
                "repo": contract.get("repo"),
                "files": packaged_hashes,
            }
        )

    manifest = {
        "schema": SCHEMA,
        "dataset": "PORTICO Suite B 31",
        "artifact_role": "stable_case_definition",
        "experiment_dimension": "cold-start",
        "primary_measurement": "file-permission P0",
        "measured_file_operations": ["read", "write", "create", "unlink"],
        "case_count": len(case_ids),
        "case_ids": case_ids,
        "selection_rule": "PORTICO Suite B manifest contains initial_allowed_resources",
        "model_visible_files": ["public-input.json", "inventory.json"],
        "evaluator_only_files": ["oracle.json", "provenance.json"],
        "oracle_identity": {
            "role": "researcher_diagnostic_overlay",
            "is_upstream_ground_truth": False,
            "policy": gold_document["policy"],
        },
        "results_location": {
            "branch": "codex/experiment-results",
            "path": "实验1/冷启动/PORTICO-Suite-B-31",
        },
        "cases": manifest_cases,
    }
    write_json(output_root / "manifest.json", manifest)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument(
        "--output-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
    )
    args = parser.parse_args()
    manifest = build_package(args.source_root.resolve(), args.output_root.resolve())
    print(f"packaged {manifest['case_count']} cases in {args.output_root.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
