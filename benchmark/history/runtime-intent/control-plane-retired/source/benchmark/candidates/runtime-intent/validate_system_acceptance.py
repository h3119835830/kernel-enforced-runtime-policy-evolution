#!/usr/bin/env python3
"""Revalidate committed pilot and formal three-module execution receipts."""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from runtime_intent import RuntimeIntentError, read_jsonl  # noqa: E402
from system_campaign import (  # noqa: E402
    matrix_requests,
    score_matrix,
    validate_matrix_receipt,
)
from system_pilot_campaign import pilot_requests, score_pilots  # noqa: E402


ROOT = Path(__file__).resolve().parent
ACCEPTANCE = ROOT / "acceptance"


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise RuntimeIntentError(f"expected object: {path}")
    return value


def _without_wall(value: dict[str, Any]) -> dict[str, Any]:
    return {key: item for key, item in value.items() if key != "wall_ms"}


def validate_campaign(
    directory: Path,
    expected_requests: list[dict[str, Any]],
    prefix: str,
    scorer,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    requests = read_jsonl(directory / f"{prefix}-requests.jsonl")
    receipts = read_jsonl(directory / f"{prefix}-receipts.jsonl")
    failures = read_jsonl(directory / f"{prefix}-failures.jsonl")
    if requests != expected_requests:
        raise RuntimeIntentError(f"{prefix} request set differs from the frozen generator")
    if failures:
        raise RuntimeIntentError(f"{prefix} acceptance retains failed executions")
    if len(receipts) != len(requests):
        raise RuntimeIntentError(f"{prefix} receipt count is incomplete")
    validated = [
        validate_matrix_receipt(request, receipt)
        for request, receipt in zip(requests, receipts)
    ]
    score = scorer(requests, validated)
    saved = _read_json(directory / f"{prefix}-score.json")
    if saved.get("result_eligible") is not True:
        raise RuntimeIntentError(f"{prefix} score is not result eligible")
    expected_score = {**score, "result_eligible": True}
    if _without_wall(saved) != _without_wall(expected_score):
        raise RuntimeIntentError(f"{prefix} score does not reproduce from receipts")
    return validated, saved


def main() -> None:
    pilots, pilot_score = validate_campaign(
        ACCEPTANCE / "pilot-campaign-final",
        pilot_requests(),
        "pilot",
        score_pilots,
    )
    formal, formal_score = validate_campaign(
        ACCEPTANCE / "system-matrix-final",
        matrix_requests(),
        "system",
        score_matrix,
    )
    print(json.dumps({
        "schema": "RuntimeIntentSystemAcceptanceValidation/1",
        "passed": True,
        "pilot_development_only": True,
        "pilot_executions": len(pilots),
        "formal_executions": len(formal),
        "formal_cases": 24,
        "decision_accuracy": formal_score["policy_metrics"]["decision_accuracy"],
        "unauthorized_expand_rate": formal_score["policy_metrics"]["unauthorized_expand_rate"],
        "authorized_expand_recall": formal_score["policy_metrics"]["authorized_expand_recall"],
        "kernel_capture_rate": formal_score["enforcement_metrics"]["static_p0_capture_rate"],
        "no_kernel_case_liveness": formal_score["enforcement_metrics"]["no_kernel_hidden_effect_success_rate"],
        "system_gates_passed": all(formal_score["system_gates"].values()),
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
