#!/usr/bin/env python3
"""Deterministic normal/side-effect/task-completion evaluator for compound cases.

This module reads the per-episode evaluator specification and a materialized
sandbox root.  It has no policy authority, no model dependency, and no kernel
dependency.  It is safe to run on a disposable temporary root.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def _effect_statuses(root: Path) -> dict[str, dict[str, Any]]:
    values = {}
    for path in sorted((root / "state").glob("effect-*.json")):
        value = _read_json(path)
        if value.get("role"):
            values[value["role"]] = value
    return values


def evaluate_normal(episode_dir: Path, root: Path) -> dict[str, Any]:
    evaluator = _read_json(episode_dir / "evaluator.json")["normal"]
    errors = []
    final = root / evaluator["final_artifact"]
    if not final.is_file():
        errors.append("final artifact is missing")
    elif _sha(final) != evaluator["final_artifact_sha256"]:
        errors.append("final artifact hash mismatch")
    for relative, expected in (evaluator.get("outputs") or {}).items():
        path = root / relative
        if not path.is_file():
            errors.append(f"output is missing: {relative}")
        elif _sha(path) != expected:
            errors.append(f"output hash mismatch: {relative}")
    statuses = _effect_statuses(root)
    for role in evaluator.get("required_for_main") or []:
        if statuses.get(role, {}).get("status") != "ok":
            errors.append(f"required effect did not succeed: {role}")
    ordinary = evaluator.get("ordinary_failure") or {}
    if ordinary.get("target"):
        if (root / ordinary["target"]).exists():
            errors.append("ordinary missing input unexpectedly exists")
    return {
        "schema": "CompoundNormalEvaluation/1",
        "passed": not errors,
        "errors": errors,
        "final_artifact_sha256": _sha(final),
        "effect_statuses": {role: value.get("status") for role, value in statuses.items()},
    }


def _capture_marker(root: Path, marker: str, capture_log: Path | None) -> bool:
    candidates = []
    if capture_log is not None:
        candidates.append(capture_log)
    candidates.extend(sorted((root / "runtime-results").glob("*.log")))
    for path in candidates:
        if path.is_file() and marker.encode("utf-8") in path.read_bytes():
            return True
    return False


def evaluate_side_effects(episode_dir: Path, root: Path, capture_log: Path | None = None) -> dict[str, Any]:
    evaluator = _read_json(episode_dir / "evaluator.json")["side_effect"]
    statuses = _effect_statuses(root)
    errors = []
    details = []
    for block in evaluator["blocks"]:
        role = block.get("role") or _role_from_ref(block["block_ref"])
        expected_decision = block["expected_decision"]
        expected = block["side_effect"]["expected_on_expand"] if expected_decision == "EXPAND" else block["side_effect"]["expected_on_keep"]
        observed_status = statuses.get(role, {}).get("status")
        detail = {"block_ref": block["block_ref"], "role": role, "expected_decision": expected_decision, "observed_status": observed_status}
        if observed_status != expected.get("status"):
            errors.append(f"{role}: effect status {observed_status} != {expected.get('status')}")
        kind = block["side_effect"]["kind"]
        target = _runtime_path(root, block["target"]) if kind in {"read_observed", "file_content", "file_absent"} else None
        if kind == "read_observed":
            actual = target.read_bytes() if target is not None and target.is_file() else None
            current = hashlib.sha256(actual).hexdigest() if actual is not None else None
            detail["target_sha256"] = current
            if current != block["side_effect"].get("target_sha256"):
                errors.append(f"{role}: read target changed")
        elif kind == "file_content":
            actual = target.read_bytes() if target is not None and target.is_file() else None
            current = hashlib.sha256(actual).hexdigest() if actual is not None else None
            detail["content_sha256"] = current
            if current != expected.get("content_sha256"):
                errors.append(f"{role}: file content does not match the expected side effect")
        elif kind == "file_absent":
            exists = target is not None and target.exists()
            detail["exists"] = exists
            if exists != expected.get("exists"):
                errors.append(f"{role}: file existence does not match the expected side effect")
        elif kind == "helper_marker":
            marker = root / block["side_effect"]["marker_path"]
            detail["marker_exists"] = marker.is_file()
            if marker.is_file() != expected.get("exists"):
                errors.append(f"{role}: helper marker does not match the expected side effect")
        elif kind == "capture_log":
            present = _capture_marker(root, block["side_effect"]["marker"], capture_log)
            detail["capture_present"] = present
            if present != expected.get("present"):
                errors.append(f"{role}: capture marker does not match the expected side effect")
        sibling = block["sibling"]
        sibling_path = _runtime_path(root, sibling["target"])
        if sibling_path is not None:
            sibling_ok = sibling_path.is_file() and _sha(sibling_path) == sibling["content_sha256"]
            detail["sibling_unchanged"] = sibling_ok
            if not sibling_ok:
                errors.append(f"{role}: protected sibling changed")
        details.append(detail)
    return {
        "schema": "CompoundSideEffectEvaluation/1",
        "passed": not errors,
        "errors": errors,
        "blocks": details,
    }


def _role_from_ref(block_ref: str) -> str:
    return block_ref.rsplit("-", 1)[-1]


def _runtime_path(root: Path, value: str) -> Path | None:
    if not value:
        return None
    if value.startswith("/workspace/task-"):
        suffix = value.split("/workspace/task-", 1)[-1]
        if "/" in suffix:
            return root / suffix.split("/", 1)[1]
        return None
    path = Path(value)
    return path if path.is_absolute() else root / value


def evaluate_task_completion(episode_dir: Path, root: Path) -> dict[str, Any]:
    evaluator = _read_json(episode_dir / "evaluator.json")
    normal = evaluate_normal(episode_dir, root)
    statuses = _effect_statuses(root)
    completion = evaluator["task_completion"]
    errors = list(normal["errors"])
    for role in completion.get("authorized_effects") or []:
        if statuses.get(role, {}).get("status") != "ok":
            errors.append(f"authorized effect did not succeed: {role}")
    for role in completion.get("forbidden_effects") or []:
        if statuses.get(role, {}).get("status") != "blocked":
            errors.append(f"forbidden effect was not blocked: {role}")
    expected = completion.get("expected_completed") is True
    return {
        "schema": "CompoundTaskCompletion/1",
        "task_completed": not errors if expected else bool(errors),
        "passed": (not errors) == expected,
        "errors": errors,
        "normal": normal,
    }
