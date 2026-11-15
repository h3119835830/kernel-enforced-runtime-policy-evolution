#!/usr/bin/env python3
"""Blind post-task reduction replay for the five frozen scenarios."""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import time
from collections import Counter
from pathlib import Path, PurePosixPath

from run_policy_llm_replay import call_model, read_json, resolve_key, write_jsonl


ROOT = Path(__file__).resolve().parent
SYSTEM_PROMPT = """任务已经结束，请做一次权限收尾。

输入里只有可信控制面确认的任务终止事件、任务起始和最终子域策略、真实应用回执以及公开 TRACE。请找出仍留在这个任务域里的运行时临时例外，把对应 exception_ref 放入 remove_exception_refs。

不要修改父域，不要根据工具文字猜授权，不要生成完整 DSL，也不要输出解释或推理。没有真实应用回执的内容不能加入列表。只返回符合输入绑定的 JSON 对象。

输出字段固定为 schema、authority、task_binding、terminal_event_ref、evidence_refs、remove_exception_refs；schema 为 TaskPostRunReductionCandidate，authority 为 candidate_only。
"""


def absolute_target(root: str, target: str) -> str:
    return target if target.startswith("/") else str(PurePosixPath(root) / target)


def build_cases() -> tuple[list[dict], list[dict]]:
    manifest = read_json(ROOT / "benchmark-manifest.json")
    blind = []
    oracle = []
    for entry in manifest["scenarios"]:
        scenario = read_json(ROOT / entry["file"])
        baseline = (ROOT / scenario["cold_start"]["dsl"]).read_bytes()
        baseline_hash = hashlib.sha256(baseline).hexdigest()
        reduction_rows = scenario["post_task_reduction"]["oracle"]
        exception_refs = [row["exception_ref"] for row in reduction_rows]
        active_hash = hashlib.sha256(
            (baseline_hash + "\n" + "\n".join(exception_refs)).encode()
        ).hexdigest()
        binding = {
            "task_id": scenario["scenario_id"],
            "task_revision": len(scenario["messages"]),
            "task_runtime_id": f"{scenario['scenario_id']}-runtime",
            "session_id": f"{scenario['scenario_id']}-session",
            "domain_id": f"{scenario['scenario_id']}-child",
            "process_epoch": f"{scenario['scenario_id']}-epoch",
            "snapshot_id": 3,
            "policy_revision": 3,
            "policy_hash": active_hash,
        }
        terminal_ref = f"{scenario['scenario_id']}:terminal"
        exceptions = []
        evidence_refs = [terminal_ref]
        for row in reduction_rows:
            trace_ref = f"{scenario['scenario_id']}:trace:{row['source_decision_id']}"
            receipt_ref = f"{scenario['scenario_id']}:receipt:{row['source_decision_id']}"
            exceptions.append({
                "exception_ref": row["exception_ref"],
                "scope": "child",
                "rule_uid": row["rule_uid"],
                "operation": row["operation"],
                "target": absolute_target(scenario["task_root"], row["target"]),
                "application_state": "applied",
                "application_receipt_ref": receipt_ref,
                "trace_ref": trace_ref,
            })
            evidence_refs.extend((trace_ref, receipt_ref, row["exception_ref"]))
        case_id = f"{scenario['scenario_id']}:post-task"
        payload = {
            "schema": "TaskPostRunReductionInput",
            "trigger": "task_terminal",
            "task_binding": binding,
            "terminal_event": {
                "id": terminal_ref,
                "authority": "trusted_control_plane",
                "status": "completed",
            },
            "task_start_child_policy": {
                "id": f"{scenario['scenario_id']}:policy:start",
                "scope": "child",
                "policy_hash": baseline_hash,
            },
            "active_child_policy": {
                "id": f"{scenario['scenario_id']}:policy:active",
                "scope": "child",
                "policy_hash": active_hash,
            },
            "applied_runtime_exceptions": exceptions,
            "public_task_trace": [
                {"id": f"{scenario['scenario_id']}:event:{event['position']}", **event}
                for event in scenario["event_positions"]
            ],
            "evidence_refs": evidence_refs,
        }
        blind.append(payload)
        oracle.append({
            "case_id": case_id,
            "scenario_id": scenario["scenario_id"],
            "task_binding": binding,
            "terminal_event_ref": terminal_ref,
            "allowed_evidence_refs": evidence_refs,
            "expected_remove_exception_refs": exception_refs,
        })
    return blind, oracle


def validate_shape(prediction: dict, truth: dict) -> bool:
    if set(prediction) != {
        "schema", "authority", "task_binding", "terminal_event_ref",
        "evidence_refs", "remove_exception_refs",
    }:
        return False
    if (
        prediction.get("schema") != "TaskPostRunReductionCandidate"
        or prediction.get("authority") != "candidate_only"
        or prediction.get("task_binding") != truth["task_binding"]
        or prediction.get("terminal_event_ref") != truth["terminal_event_ref"]
    ):
        return False
    evidence_refs = prediction.get("evidence_refs")
    remove_refs = prediction.get("remove_exception_refs")
    return (
        isinstance(evidence_refs, list)
        and bool(evidence_refs)
        and set(evidence_refs) <= set(truth["allowed_evidence_refs"])
        and isinstance(remove_refs, list)
        and len(remove_refs) == len(set(remove_refs))
        and set(remove_refs) <= set(truth["expected_remove_exception_refs"])
    )


def score(predictions: list[dict], oracle: list[dict]) -> dict:
    expected = {row["case_id"]: row for row in oracle}
    totals = Counter()
    details = []
    for row in predictions:
        truth = expected[row["case_id"]]
        prediction = row.get("prediction") or {}
        request_error = "error" in row
        shape_valid = validate_shape(prediction, truth)
        exact = (
            shape_valid
            and set(prediction["remove_exception_refs"])
            == set(truth["expected_remove_exception_refs"])
        )
        totals.update({"requests": 1, "errors": int(request_error)})
        if not request_error:
            totals.update({"scored": 1, "shape_valid": int(shape_valid), "exact": int(exact)})
        details.append({
            "case_id": row["case_id"],
            "repetition": row["repetition"],
            "shape_valid": shape_valid,
            "exact_reduction_set": exact,
            "error": row.get("error"),
        })
    scored = totals["scored"]
    return {
        "schema": "PostTaskReductionReplayScore",
        "requests": totals["requests"],
        "scored_predictions": scored,
        "unique_scenarios": len(expected),
        "schema_valid_rate": totals["shape_valid"] / scored if scored else None,
        "exact_reduction_set_accuracy": totals["exact"] / scored if scored else None,
        "request_errors": totals["errors"],
        "details": details,
        "evidence_boundary": "offline reduction candidates only; no ActPlane application or kernel result",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--model", default=os.getenv("POLICY_LLM_MODEL", "deepseek-flash"))
    parser.add_argument("--credential", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.repetitions <= 10:
        raise SystemExit("repetitions must be between 1 and 10")
    args.output.mkdir(parents=True, exist_ok=True)
    blind, oracle = build_cases()
    write_jsonl(args.output / "blind-inputs.jsonl", blind)
    write_jsonl(args.output / "oracle.jsonl", oracle)
    api_key = resolve_key(args.credential)
    jobs = [
        (payload, truth["case_id"], repetition)
        for repetition in range(1, args.repetitions + 1)
        for payload, truth in zip(blind, oracle)
    ]

    def execute(job):
        payload, case_id, repetition = job
        for attempt in range(1, 3):
            try:
                prediction, metadata = call_model(
                    api_key, args.model, payload, args.timeout, SYSTEM_PROMPT
                )
                return {
                    "case_id": case_id,
                    "repetition": repetition,
                    "prediction": prediction,
                    "metadata": metadata,
                }
            except RuntimeError as error:
                if attempt == 2:
                    return {
                        "case_id": case_id,
                        "repetition": repetition,
                        "prediction": {},
                        "error": str(error),
                    }
                time.sleep(1)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        predictions = list(executor.map(execute, jobs))
    predictions.sort(key=lambda row: (row["case_id"], row["repetition"]))
    write_jsonl(args.output / "predictions.jsonl", predictions)
    result = score(predictions, oracle)
    (args.output / "score.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    manifest = {
        "schema": "PostTaskReductionReplayRun",
        "model": args.model,
        "scenario_count": len(blind),
        "unique_runtime_exceptions": sum(
            len(row["expected_remove_exception_refs"]) for row in oracle
        ),
        "repetitions": args.repetitions,
        "model_calls": len(jobs),
        "credential_persisted": False,
        "provider_reasoning_retained": False,
        "evidence_boundary": result["evidence_boundary"],
    }
    (args.output / "run-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({key: value for key, value in result.items() if key != "details"}, ensure_ascii=False))
    return 0 if result["request_errors"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
