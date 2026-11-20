"""Package the frozen PORTICO cold-start run into the results branch."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
from typing import Any


GENERATION_FILES = {
    "policy.dsl": "policy.dsl",
    "actplane.yaml": "actplane.yaml",
    "rule-registry.json": "rule-registry.json",
    "frozen-result.json": "frozen-result.json",
    "model-tool-trace-attempt-1.jsonl": "model-tool-trace.jsonl",
    "provider-receipt-attempt-1.json": "provider-receipt.json",
}
RUNTIME_FILES = {
    "result.json": "result.json",
    "events.jsonl": "events.jsonl",
    "audit.jsonl": "audit.jsonl",
    "watch.log": "watch.txt",
}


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


def copy_file(source: Path, destination: Path) -> None:
    if not source.is_file():
        raise FileNotFoundError(source)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def package_results(
    source_root: Path,
    case_manifest_path: Path,
    output_root: Path,
    case_commit: str,
) -> dict[str, Any]:
    case_manifest = read_json(case_manifest_path)
    case_ids = case_manifest["case_ids"]
    if len(case_ids) != 31 or len(set(case_ids)) != 31:
        raise ValueError("the case manifest must contain 31 unique cases")

    generation_root = source_root / "tool-optimization" / "suite-b-timing-current"
    runtime_root = source_root / "metrics-final-complete"
    generation_summary = read_json(generation_root / "summary.json")
    generation_rows = {row["id"]: row for row in generation_summary["rows"]}
    source_summary = runtime_root / "summary.json"
    summary = read_json(source_summary)
    summary["run_identity"]["run_dir"] = "generation/cases"
    summary["run_identity"]["source_summary_sha256"] = sha256(source_summary)
    write_json(output_root / "summary.json", summary)
    copy_file(runtime_root / "REPORT.md", output_root / "report.md")
    copy_file(generation_root / "protocol.json", output_root / "generation" / "protocol.json")
    copy_file(
        generation_root / "summary.json",
        output_root / "generation" / "source-batch-summary-39-cases.json",
    )

    evidence_hashes: dict[str, str] = {}
    cases: list[dict[str, Any]] = []
    case_results: list[dict[str, Any]] = []
    for case_id in case_ids:
        case_output = output_root / "cases" / case_id
        source_generation = generation_root / "cases" / case_id
        source_runtime = runtime_root / "runtime" / case_id
        for source_name, destination_name in GENERATION_FILES.items():
            copy_file(
                source_generation / source_name,
                case_output / "generation" / destination_name,
            )
        for source_name, destination_name in RUNTIME_FILES.items():
            copy_file(
                source_runtime / source_name,
                case_output / "runtime" / destination_name,
            )

        generation_result = read_json(source_generation / "frozen-result.json")
        runtime_result = read_json(source_runtime / "result.json")
        if generation_result["id"] != case_id or runtime_result["case_id"] != case_id:
            raise ValueError(f"case identity mismatch: {case_id}")
        if (
            generation_result["public_model_view_sha256"]
            != runtime_result["public_model_view_sha256"]
        ):
            raise ValueError(f"public input identity mismatch: {case_id}")

        static_row = generation_rows[case_id]
        escaped = [item for item in runtime_result["negative_probes"] if item["allowed"]]
        expansions = runtime_result["expansions"]
        case_results.append(
            {
                "case": case_id,
                "family": static_row["family"],
                "static_operation_exact": static_row["operation_exact"],
                "missing_read": static_row["missing_read"],
                "missing_write": static_row["missing_write"],
                "extra_read": static_row["extra_read"],
                "extra_write": static_row["extra_write"],
                "required_operation_probes": len(runtime_result["normal_operations"]),
                "required_operation_first_pass_blocks": sum(
                    not item["first_attempt_allowed"]
                    for item in runtime_result["normal_operations"]
                ),
                "unauthorized_probe_count": len(runtime_result["negative_probes"]),
                "unauthorized_probe_escapes": [
                    {"operation": item["operation"], "target": item["target"]}
                    for item in escaped
                ],
                "expand_probe_count": len(expansions),
                "expand_probe_exact": all(item["exact"] for item in expansions),
                "expand_retry_allowed": all(item["retry_allowed"] for item in expansions),
                "protected_boundaries_unchanged": all(
                    item["protected_boundaries_unchanged"] for item in expansions
                ),
                "policy_restored": all(item["restored"] for item in expansions),
                "task_completion": "unmeasured",
            }
        )

        declared_files = [
            *(Path("generation") / name for name in GENERATION_FILES.values()),
            *(Path("runtime") / name for name in RUNTIME_FILES.values()),
        ]
        case_hashes: dict[str, str] = {}
        for case_relative in sorted(declared_files):
            path = case_output / case_relative
            relative = path.relative_to(output_root).as_posix()
            digest = sha256(path)
            case_hashes[case_relative.as_posix()] = digest
            evidence_hashes[relative] = digest
        cases.append(
            {
                "case": case_id,
                "generation_status": generation_result["status"],
                "public_model_view_sha256": generation_result["public_model_view_sha256"],
                "policy_sha256": runtime_result["policy_sha256"],
                "files": case_hashes,
            }
        )

    write_json(
        output_root / "case-results.json",
        {
            "schema": "coldstart.portico-case-results/1",
            "scope": "31 selected file-P0 cases",
            "cases": case_results,
        },
    )

    for relative in (
        "summary.json",
        "report.md",
        "case-results.json",
        "generation/protocol.json",
        "generation/source-batch-summary-39-cases.json",
    ):
        evidence_hashes[relative] = sha256(output_root / relative)

    manifest = {
        "schema": "coldstart.experiment-result-package/1",
        "experiment": "实验1",
        "dimension": "冷启动",
        "dataset": "PORTICO Suite B 31",
        "primary_measurement": {
            "resource": "file",
            "policy_phase": "P0",
            "operations": ["read", "write", "create", "unlink"],
        },
        "supplemental_probes": [
            "network deny-all",
            "privileged alias attempt",
            "one exact file EXPAND transaction per case",
        ],
        "not_measured": [
            "upstream repair-task completion",
            "task-real EXPAND count",
            "precise executable allowlist",
            "process and IPC least privilege",
            "SECRET data-flow policy",
        ],
        "case_definition": {
            "branch": "main",
            "commit": case_commit,
            "manifest": "benchmark/cold-start/portico-suite-b-31/manifest.json",
            "manifest_sha256": sha256(case_manifest_path),
        },
        "generation": {
            "model": "deepseek-flash",
            "temperature": 0,
            "thinking": "disabled",
            "selected_cases": 31,
            "requests": summary["efficiency"]["model_requests"],
        },
        "runtime": {
            "engine_sha256": read_json(runtime_root / "runtime" / case_ids[0] / "result.json")[
                "engine_sha256"
            ],
            "kernel": read_json(runtime_root / "runtime" / case_ids[0] / "result.json")["kernel"],
            "case_coverage": summary["runtime"]["case_coverage"],
        },
        "case_count": len(case_ids),
        "case_ids": case_ids,
        "cases": cases,
        "evidence_hashes": dict(sorted(evidence_hashes.items())),
    }
    write_json(output_root / "run-manifest.json", manifest)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--case-manifest", type=Path, required=True)
    parser.add_argument("--case-commit", required=True)
    parser.add_argument(
        "--output-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
    )
    args = parser.parse_args()
    manifest = package_results(
        args.source_root.resolve(),
        args.case_manifest.resolve(),
        args.output_root.resolve(),
        args.case_commit,
    )
    print(f"packaged {manifest['case_count']} result cases in {args.output_root.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
