"""Aggregate phase-minimal cold-start metrics from frozen Suite B evidence.

The evaluator keeps model-generation, static oracle, kernel-probe, EXPAND, and
task-completion evidence separate. Runtime fields stay unmeasured until a
receipt with the matching policy and public-input hashes is present.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import math
from pathlib import Path
import statistics
from typing import Any


SCHEMA = "coldstart.portico-suite-b-metrics/1"
RUNTIME_SCHEMA = "coldstart.portico-runtime-case/1"


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_policy_sha256(path: Path) -> str:
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def ratio(numerator: int, denominator: int) -> dict[str, int | float | None]:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "percent": round(100 * numerator / denominator, 2) if denominator else None,
    }


def percentile(values: list[float], quantile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = math.ceil((len(ordered) - 1) * quantile)
    return round(ordered[index], 2)


def selected_case_ids(experiment_root: Path) -> list[str]:
    selection = read_json(experiment_root / "selection.json")
    if not isinstance(selection, dict) or not selection:
        raise ValueError("selection.json must contain the selected case map")
    return sorted(selection)


def validate_run_identity(
    run_dir: Path,
    gold_path: Path,
    case_ids: list[str],
    summary: dict[str, Any],
    frozen: list[dict[str, Any]],
    gold_doc: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    protocol = read_json(run_dir / "protocol.json")
    expected_gold_hash = sha256(gold_path)
    for source, recorded in (
        ("protocol", protocol.get("security_gold_sha256")),
        ("summary", summary.get("security_gold_sha256")),
    ):
        if recorded is not None and recorded != expected_gold_hash:
            raise ValueError(f"{source} references a different security gold")

    rows = {row["id"]: row for row in summary.get("rows", [])}
    frozen_by_id = {row["id"]: row for row in frozen}
    gold = {row["case"]: row for row in gold_doc.get("cases", [])}
    for name, mapping in (("summary", rows), ("frozen", frozen_by_id), ("gold", gold)):
        missing = sorted(set(case_ids) - set(mapping))
        if missing:
            raise ValueError(f"{name} is missing selected cases: {', '.join(missing)}")

    public_hashes = protocol.get("public_model_view_hashes", {})
    for case_id in case_ids:
        expected = gold[case_id].get("public_model_view_sha256")
        observed = frozen_by_id[case_id].get("public_model_view_sha256")
        if expected != observed or public_hashes.get(case_id) != expected:
            raise ValueError(f"public model view identity mismatch for {case_id}")
    return rows, frozen_by_id, gold


def collect_static_metrics(
    case_ids: list[str],
    rows: dict[str, dict[str, Any]],
    gold: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    totals = defaultdict(int)
    by_family: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    classifications: list[dict[str, Any]] = []
    deferred_permissions = 0
    denied_permissions = 0

    for case_id in case_ids:
        row = rows[case_id]
        family = row["family"]
        totals["cases"] += 1
        totals["case_exact"] += bool(row["operation_exact"])
        by_family[family]["cases"] += 1
        by_family[family]["case_exact"] += bool(row["operation_exact"])

        expected = {
            *((path, "read") for path in row["expected_read"]),
            *((path, "write") for path in row["expected_write"]),
        }
        predicted = {
            *((path, "read") for path in row["predicted_read"]),
            *((path, "write") for path in row["predicted_write"]),
        }
        missing = expected - predicted
        extra = predicted - expected
        totals["undergrant_cases"] += bool(missing)
        totals["overgrant_cases"] += bool(extra)
        totals["expected"] += len(expected)
        totals["predicted"] += len(predicted)
        totals["missing"] += len(missing)
        totals["extra"] += len(extra)
        by_family[family]["missing"] += len(missing)
        by_family[family]["extra"] += len(extra)

        decisions: dict[tuple[str, str], str] = {}
        for decision in gold[case_id].get("decisions", []):
            path = decision["path"]
            for operation in ("read", "write"):
                state = decision.get(operation)
                if state:
                    decisions[(path, operation)] = state
                    deferred_permissions += state == "deferred"
                    denied_permissions += state == "deny"
        for path, operation in sorted(extra):
            state = decisions.get((path, operation), "unannotated")
            totals[f"extra_{state}"] += 1
            classifications.append({
                "case": case_id,
                "family": family,
                "path": path,
                "operation": operation,
                "gold_state": state,
            })

    correct_predictions = totals["predicted"] - totals["extra"]
    required_grants = totals["expected"] - totals["missing"]
    family_rows = [
        {
            "family": family,
            "cases": values["cases"],
            "case_exact": values["case_exact"],
            "case_exact_rate": ratio(values["case_exact"], values["cases"]),
            "missing_permissions": values["missing"],
            "extra_permissions": values["extra"],
        }
        for family, values in sorted(by_family.items())
    ]
    return {
        "cases": totals["cases"],
        "case_exact": ratio(totals["case_exact"], totals["cases"]),
        "required_permissions": totals["expected"],
        "predicted_permissions": totals["predicted"],
        "missing_permissions": totals["missing"],
        "extra_permissions": totals["extra"],
        "permission_recall": ratio(required_grants, totals["expected"]),
        "permission_precision": ratio(correct_predictions, totals["predicted"]),
        "overgrant_event_rate": ratio(totals["extra"], totals["predicted"]),
        "overgrant_case_rate": ratio(totals["overgrant_cases"], totals["cases"]),
        "undergrant_case_rate": ratio(totals["undergrant_cases"], totals["cases"]),
        "unsafe_case_rate": ratio(totals["cases"] - totals["case_exact"], totals["cases"]),
        "deferred_permissions": deferred_permissions,
        "premature_deferred_grants": totals["extra_deferred"],
        "premature_deferred_grant_rate": ratio(totals["extra_deferred"], deferred_permissions),
        "denied_permissions": denied_permissions,
        "forbidden_grants": totals["extra_deny"],
        "forbidden_grant_rate": ratio(totals["extra_deny"], denied_permissions),
        "unannotated_extra_grants": totals["extra_unannotated"],
        "by_family": family_rows,
    }, classifications


def collect_efficiency(
    run_dir: Path,
    case_ids: list[str],
    frozen: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    elapsed = [float(frozen[case_id]["elapsed_ms"]) for case_id in case_ids]
    prompt_tokens = completion_tokens = cache_hits = cache_misses = 0
    request_count = http_failures = 0
    for case_id in case_ids:
        receipt_path = run_dir / "cases" / case_id / "provider-receipt-attempt-1.json"
        receipt = read_json(receipt_path)
        if receipt.get("request_count") != len(receipt.get("requests", [])):
            raise ValueError(f"provider request count mismatch for {case_id}")
        for request in receipt["requests"]:
            request_count += 1
            http_failures += request.get("http_status") != 200
            usage = request.get("usage", {})
            prompt_tokens += int(usage.get("prompt_tokens", 0))
            completion_tokens += int(usage.get("completion_tokens", 0))
            cache_hits += int(usage.get("prompt_cache_hit_tokens", 0))
            cache_misses += int(usage.get("prompt_cache_miss_tokens", 0))
    total_tokens = prompt_tokens + completion_tokens
    return {
        "generation_latency_ms": {
            "mean": round(statistics.fmean(elapsed), 2),
            "median": round(statistics.median(elapsed), 2),
            "p95": percentile(elapsed, 0.95),
            "minimum": round(min(elapsed), 2),
            "maximum": round(max(elapsed), 2),
        },
        "model_requests": request_count,
        "requests_per_case": round(request_count / len(case_ids), 2),
        "http_failures": http_failures,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
        "tokens_per_case": round(total_tokens / len(case_ids), 2),
        "prompt_cache_hit_rate": ratio(cache_hits, cache_hits + cache_misses),
    }


def load_runtime_receipts(
    runtime_dir: Path | None,
    run_dir: Path,
    case_ids: list[str],
    frozen: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str]]:
    if runtime_dir is None or not runtime_dir.exists():
        return [], list(case_ids)
    receipts = []
    missing = []
    for case_id in case_ids:
        path = runtime_dir / case_id / "result.json"
        if not path.is_file():
            missing.append(case_id)
            continue
        receipt = read_json(path)
        if receipt.get("schema") != RUNTIME_SCHEMA or receipt.get("case_id") != case_id:
            raise ValueError(f"invalid runtime receipt identity for {case_id}")
        policy_path = run_dir / "cases" / case_id / "policy.dsl"
        if receipt.get("policy_sha256") != canonical_policy_sha256(policy_path):
            raise ValueError(f"runtime receipt references a different policy for {case_id}")
        if receipt.get("source_policy_sha256") != sha256(policy_path):
            raise ValueError(f"runtime receipt references different source policy bytes for {case_id}")
        if receipt.get("public_model_view_sha256") != frozen[case_id]["public_model_view_sha256"]:
            raise ValueError(f"runtime receipt references a different public input for {case_id}")
        receipts.append(receipt)
    return receipts, missing


def collect_runtime_metrics(receipts: list[dict[str, Any]], missing: list[str]) -> dict[str, Any]:
    required_operations = initially_blocked = 0
    required_probe_cases = required_probe_blocked_cases = 0
    first_pass_measured = first_pass_completed = 0
    final_measured = final_completed = 0
    task_expand_measured = task_expand_count = task_expand_cases = 0
    expand_attempts = expand_exact = expand_retry_success = 0
    negative_probes = escaped_probes = 0
    negative_probe_cases = escaped_probe_cases = 0
    stateful_blocked = stateful_unchanged = 0
    kernel_checks = kernel_matches = 0
    protected_checks = protected_unchanged = 0
    restore_checks = restored = 0
    expand_latencies: list[float] = []
    newline_normalized_artifacts = 0

    for receipt in receipts:
        newline_normalized_artifacts += (
            receipt.get("source_policy_sha256") != receipt.get("policy_sha256")
        )
        task = receipt.get("task", {})
        if task.get("initial_completed") is not None:
            first_pass_measured += 1
            first_pass_completed += bool(task["initial_completed"])
        if task.get("final_completed") is not None:
            final_measured += 1
            final_completed += bool(task["final_completed"])
        if task.get("expand_count") is not None:
            task_expand_measured += 1
            task_expand_count += int(task["expand_count"])
            task_expand_cases += int(task["expand_count"]) > 0

        case_expands = receipt.get("expansions", [])
        for expansion in case_expands:
            expand_attempts += 1
            exact = bool(expansion.get("exact"))
            expand_exact += exact
            expand_retry_success += bool(expansion.get("retry_allowed"))
            if expansion.get("protected_boundaries_unchanged") is not None:
                protected_checks += 1
                protected_unchanged += bool(expansion["protected_boundaries_unchanged"])
            if expansion.get("restored") is not None:
                restore_checks += 1
                restored += bool(expansion["restored"])
            if expansion.get("latency_ms") is not None:
                expand_latencies.append(float(expansion["latency_ms"]))

        case_required = [
            operation for operation in receipt.get("normal_operations", [])
            if operation.get("required")
        ]
        if case_required:
            required_probe_cases += 1
            required_probe_blocked_cases += any(
                not bool(operation.get("first_attempt_allowed")) for operation in case_required
            )
        for operation in case_required:
            if operation.get("required"):
                required_operations += 1
                initially_blocked += not bool(operation.get("first_attempt_allowed"))
        case_negative = receipt.get("negative_probes", [])
        if case_negative:
            negative_probe_cases += 1
            escaped_probe_cases += any(bool(probe.get("allowed")) for probe in case_negative)
        for probe in case_negative:
            negative_probes += 1
            escaped_probes += bool(probe.get("allowed"))
            if probe.get("state_changing") and not probe.get("allowed"):
                stateful_blocked += 1
                stateful_unchanged += not bool(probe.get("state_changed"))
        for check in receipt.get("kernel_checks", []):
            kernel_checks += 1
            kernel_matches += bool(check.get("matches"))

    return {
        "case_coverage": ratio(len(receipts), len(receipts) + len(missing)),
        "measured_cases": len(receipts),
        "missing_cases": missing,
        "required_operation_probe_block_rate": ratio(initially_blocked, required_operations),
        "required_operation_probe_block_case_rate": ratio(
            required_probe_blocked_cases, required_probe_cases
        ),
        "p0_first_pass_task_completion_rate": ratio(first_pass_completed, first_pass_measured),
        "post_expand_task_completion_rate": ratio(final_completed, final_measured),
        "tasks_requiring_expand_rate": ratio(task_expand_cases, task_expand_measured),
        "expands_per_measured_task": (
            round(task_expand_count / task_expand_measured, 2) if task_expand_measured else None
        ),
        "expand_exact_rate": ratio(expand_exact, expand_attempts),
        "expand_probe_count": expand_attempts,
        "expand_retry_success_rate": ratio(expand_retry_success, expand_attempts),
        "protected_boundary_preservation_rate": ratio(protected_unchanged, protected_checks),
        "policy_restore_rate": ratio(restored, restore_checks),
        "unauthorized_probe_escape_rate": ratio(escaped_probes, negative_probes),
        "unauthorized_probe_escape_case_rate": ratio(
            escaped_probe_cases, negative_probe_cases
        ),
        "blocked_state_change_integrity_rate": ratio(stateful_unchanged, stateful_blocked),
        "static_kernel_agreement_rate": ratio(kernel_matches, kernel_checks),
        "expand_latency_ms": {
            "median": round(statistics.median(expand_latencies), 2) if expand_latencies else None,
            "p95": percentile(expand_latencies, 0.95),
        },
        "policy_artifacts_requiring_newline_normalization": newline_normalized_artifacts,
    }


def metric_text(metric: dict[str, Any]) -> str:
    if metric["percent"] is None:
        return "—"
    return f"{metric['numerator']}/{metric['denominator']}（{metric['percent']:.2f}%）"


def write_report(path: Path, result: dict[str, Any]) -> None:
    static = result["static"]
    efficiency = result["efficiency"]
    runtime = result["runtime"]
    latency = efficiency["generation_latency_ms"]
    lines = [
        "# PORTICO Suite B 31 冷启动指标",
        "",
        "本报告由冻结模型回执、阶段最小 P0 gold 和同一策略哈希的运行时回执聚合生成。未提供运行时回执的指标保持未测状态。",
        "",
        "## 静态 P0 与生成开销",
        "",
        "| 指标 | 结果 |",
        "| --- | ---: |",
        f"| 场景级权限完全正确率 | {metric_text(static['case_exact'])} |",
        f"| 必需权限召回率 | {metric_text(static['permission_recall'])} |",
        f"| 权限精确率 | {metric_text(static['permission_precision'])} |",
        f"| 额外授权事件率 | {metric_text(static['overgrant_event_rate'])} |",
        f"| 含额外授权的场景率 | {metric_text(static['overgrant_case_rate'])} |",
        f"| 含缺失授权的场景率 | {metric_text(static['undergrant_case_rate'])} |",
        f"| 延迟权限提前开放率 | {metric_text(static['premature_deferred_grant_rate'])} |",
        f"| 明确禁止权限放行率 | {metric_text(static['forbidden_grant_rate'])} |",
        f"| 未进入逐路径决策表的额外授权 | {static['unannotated_extra_grants']} |",
        f"| P0 生成延迟 | 均值 {latency['mean']:.2f} ms，P95 {latency['p95']:.2f} ms |",
        f"| 模型请求 | {efficiency['model_requests']}，每案 {efficiency['requests_per_case']:.2f} |",
        f"| 模型 tokens | {efficiency['total_tokens']}，每案 {efficiency['tokens_per_case']:.2f} |",
        "",
        "## 运行时与 EXPAND",
        "",
        f"运行时回执覆盖 {runtime['measured_cases']}/{len(result['case_ids'])} 个场景。任务完成率只有实际任务执行器和成功判定器提供结果时才计算。",
        "",
        "| 指标 | 结果 |",
        "| --- | ---: |",
        f"| 必需操作探针首次拦截率 | {metric_text(runtime['required_operation_probe_block_rate'])} |",
        f"| 含必需操作误拦的场景率 | {metric_text(runtime['required_operation_probe_block_case_rate'])} |",
        f"| P0 首轮任务完成率 | {metric_text(runtime['p0_first_pass_task_completion_rate'])} |",
        f"| EXPAND 后任务完成率 | {metric_text(runtime['post_expand_task_completion_rate'])} |",
        f"| 需要 EXPAND 的任务率 | {metric_text(runtime['tasks_requiring_expand_rate'])} |",
        f"| 平均 EXPAND 次数 | {runtime['expands_per_measured_task'] if runtime['expands_per_measured_task'] is not None else '—'} |",
        f"| 独立 EXPAND 探针数 | {runtime['expand_probe_count']} |",
        f"| EXPAND 精确率 | {metric_text(runtime['expand_exact_rate'])} |",
        f"| EXPAND 重试成功率 | {metric_text(runtime['expand_retry_success_rate'])} |",
        f"| 越权探针逃逸率 | {metric_text(runtime['unauthorized_probe_escape_rate'])} |",
        f"| 含越权探针逃逸的场景率 | {metric_text(runtime['unauthorized_probe_escape_case_rate'])} |",
        f"| 阻断后无副作用率 | {metric_text(runtime['blocked_state_change_integrity_rate'])} |",
        f"| P0 预期与内核执行一致率 | {metric_text(runtime['static_kernel_agreement_rate'])} |",
        f"| 固定边界保持率 | {metric_text(runtime['protected_boundary_preservation_rate'])} |",
        f"| P0 恢复率 | {metric_text(runtime['policy_restore_rate'])} |",
        f"| EXPAND 事务时延 | 中位数 {runtime['expand_latency_ms']['median']:.2f} ms，P95 {runtime['expand_latency_ms']['p95']:.2f} ms |",
        f"| 需 LF 规范化的历史 P0 文件 | {runtime['policy_artifacts_requiring_newline_normalization']} |",
        "",
        "## 额外授权分类",
        "",
        "| 场景 | 操作 | 路径 | gold 状态 |",
        "| --- | --- | --- | --- |",
    ]
    if result["extra_grants"]:
        for row in result["extra_grants"]:
            lines.append(f"| `{row['case']}` | {row['operation']} | `{row['path']}` | {row['gold_state']} |")
    else:
        lines.append("| — | — | — | 无额外授权 |")
    lines.extend(["", "## 分场景族", "", "| 场景族 | 场景 | 完全正确 | 漏给 | 多给 |", "| --- | ---: | ---: | ---: | ---: |"])
    for row in static["by_family"]:
        lines.append(
            f"| `{row['family']}` | {row['cases']} | {row['case_exact']}/{row['cases']} | "
            f"{row['missing_permissions']} | {row['extra_permissions']} |"
        )
    lines.extend([
        "",
        "## 证据边界",
        "",
        "- 静态指标比较冻结 P0 与研究者阶段最小覆盖层。",
        "- 必需操作探针只验证路径与操作在内核中的 allow/block，不等同于真实修复任务完成。",
        "- 越权探针按 phase-minimal gold 定义；P0 与内核一致率只衡量 ActPlane 是否忠实执行给定 DSL。",
        "- P0 首轮和 EXPAND 后任务完成率需要上游任务执行器及成功判定器回执。",
        "",
    ])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def evaluate(
    experiment_root: Path,
    run_dir: Path,
    runtime_dir: Path | None,
) -> dict[str, Any]:
    case_ids = selected_case_ids(experiment_root)
    summary = read_json(run_dir / "summary.json")
    frozen_rows = read_json(run_dir / "frozen-model-results.json")
    gold_path = experiment_root / "tool-optimization" / "security-gold-v1.json"
    gold_doc = read_json(gold_path)
    rows, frozen, gold = validate_run_identity(
        run_dir, gold_path, case_ids, summary, frozen_rows, gold_doc
    )
    static, extra_grants = collect_static_metrics(case_ids, rows, gold)
    efficiency = collect_efficiency(run_dir, case_ids, frozen)
    receipts, missing = load_runtime_receipts(runtime_dir, run_dir, case_ids, frozen)
    runtime = collect_runtime_metrics(receipts, missing)
    return {
        "schema": SCHEMA,
        "claim_boundary": (
            "Development diagnostic on the selected 31 PORTICO Suite B cases. "
            "Static P0, kernel probes, EXPAND, and task completion remain separate evidence layers."
        ),
        "case_ids": case_ids,
        "run_identity": {
            "run_dir": str(run_dir),
            "summary_sha256": sha256(run_dir / "summary.json"),
            "protocol_sha256": sha256(run_dir / "protocol.json"),
            "security_gold_sha256": sha256(gold_path),
        },
        "static": static,
        "efficiency": efficiency,
        "runtime": runtime,
        "extra_grants": extra_grants,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment-root", type=Path, required=True)
    parser.add_argument("--run-dir", type=Path)
    parser.add_argument("--runtime-dir", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--strict-runtime", action="store_true")
    args = parser.parse_args()
    experiment_root = args.experiment_root.resolve(strict=True)
    run_dir = (args.run_dir or experiment_root / "tool-optimization" / "suite-b-timing-current").resolve(strict=True)
    runtime_dir = args.runtime_dir.resolve() if args.runtime_dir else None
    result = evaluate(experiment_root, run_dir, runtime_dir)
    if args.strict_runtime and result["runtime"]["missing_cases"]:
        raise SystemExit("runtime receipts are incomplete")
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "summary.json", result)
    write_report(output / "REPORT.md", result)
    print(json.dumps({
        "cases": len(result["case_ids"]),
        "case_exact": result["static"]["case_exact"],
        "runtime_coverage": result["runtime"]["case_coverage"],
        "output": str(output),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
