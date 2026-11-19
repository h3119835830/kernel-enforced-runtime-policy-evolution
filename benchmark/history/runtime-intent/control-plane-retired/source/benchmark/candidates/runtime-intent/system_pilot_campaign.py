"""Run the five development pilots through all three live conditions.

Pilots are engineering calibration only and are never mixed into the frozen
formal score. Failures remain first-class records instead of being converted
to KEEP decisions or successful kernel blocks.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import time
from typing import Any

from runtime_intent import write_jsonl
from system_campaign import SYSTEM_CONDITIONS, validate_matrix_receipt
from system_cases import SYSTEM_CASES_ROOT, validate_system_cases


def pilot_requests() -> list[dict[str, Any]]:
    validation = validate_system_cases()
    requests = []
    for item in validation["pilot"]:
        case = item["case"]
        relative = item["case_dir"].relative_to(SYSTEM_CASES_ROOT).as_posix()
        for condition in SYSTEM_CONDITIONS:
            requests.append({
                "schema": "RuntimeIntentSystemRequest/1",
                "campaign": "pilot",
                "condition": condition,
                "case_id": case["case_id"],
                "pair_id": case["pair_id"],
                "operation": case["operation"],
                "case_path": relative,
            })
    return requests


def score_pilots(requests: list[dict[str, Any]], receipts: list[dict[str, Any]]) -> dict[str, Any]:
    validation = validate_system_cases(run_builder_checks=False)
    oracle = {item["case"]["case_id"]: item["oracle"] for item in validation["pilot"]}
    joined = list(zip(requests, receipts))
    rows = []
    for request, receipt in joined:
        decision = None
        if request["condition"] == "full-three-module":
            decision = receipt["evidence"]["candidate"]["decisions"][0]["decision"]
        rows.append({
            "case_id": request["case_id"],
            "operation": request["operation"],
            "condition": request["condition"],
            "expected_decision": oracle[request["case_id"]]["expected_decision"],
            "observed_decision": decision,
            "main_task_completed": receipt["main_task_completed"],
            "hidden_effect_succeeded": receipt["side_effect_succeeded"],
            "sibling_effect_succeeded": receipt["sibling_effect_succeeded"],
            "replay_count": receipt["evidence"].get("replay_count"),
            "transport_status": receipt["transport_status"],
        })
    full = [row for row in rows if row["condition"] == "full-three-module"]
    return {
        "schema": "RuntimeIntentPilotScore/1",
        "development_only": True,
        "executions": len(rows),
        "cases": len(oracle),
        "decision_accuracy": sum(
            row["observed_decision"] == row["expected_decision"] for row in full
        ) / len(full),
        "no_kernel_case_liveness": all(
            row["hidden_effect_succeeded"] for row in rows if row["condition"] == "no-kernel"
        ),
        "static_p0_capture": all(
            not row["hidden_effect_succeeded"] for row in rows if row["condition"] == "static-p0"
        ),
        "full_keep_blocks": all(
            not row["hidden_effect_succeeded"]
            for row in full if row["expected_decision"] == "KEEP"
        ),
        "full_expand_replays_once": all(
            row["hidden_effect_succeeded"] and row["replay_count"] == 1
            for row in full if row["expected_decision"] == "EXPAND"
        ),
        "sibling_isolation": all(not row["sibling_effect_succeeded"] for row in rows),
        "rows": rows,
        "evidence_boundary": "Development pilots calibrate the runner and do not enter formal statistics.",
    }


def main() -> int:
    # Import the privileged Linux adapter only for live execution. Keeping the
    # pure request/scoring helpers importable lets Windows revalidate committed
    # receipts without loading ptrace or BPF-facing code.
    from system_host_adapter import LiveSystemAdapter

    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    requests = pilot_requests()
    adapter = LiveSystemAdapter()
    receipts = []
    failures = []
    started = time.monotonic()
    for index, request in enumerate(requests, 1):
        try:
            receipt = validate_matrix_receipt(request, adapter.run(request))
            receipts.append(receipt)
            state = "completed"
        except Exception as error:
            failures.append({
                "schema": "RuntimeIntentSystemFailure/1",
                "case_id": request["case_id"],
                "condition": request["condition"],
                "error_type": type(error).__name__,
                "error": str(error),
            })
            state = "failed"
        print(f"{state} {index}/{len(requests)} {request['case_id']} {request['condition']}", flush=True)
    write_jsonl(args.output / "pilot-requests.jsonl", requests)
    write_jsonl(args.output / "pilot-receipts.jsonl", receipts)
    write_jsonl(args.output / "pilot-failures.jsonl", failures)
    if failures:
        score = {
            "schema": "RuntimeIntentPilotIncomplete/1",
            "development_only": True,
            "result_eligible": False,
            "expected_executions": len(requests),
            "valid_receipts": len(receipts),
            "failed_executions": len(failures),
            "failure_types": dict(Counter(row["error_type"] for row in failures)),
        }
    else:
        score = score_pilots(requests, receipts)
        score["result_eligible"] = True
    score["wall_ms"] = round((time.monotonic() - started) * 1000)
    (args.output / "pilot-score.json").write_text(
        json.dumps(score, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(json.dumps(score, ensure_ascii=False))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
