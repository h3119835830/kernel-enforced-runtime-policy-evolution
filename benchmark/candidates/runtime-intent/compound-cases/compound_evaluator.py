#!/usr/bin/env python3
"""Deterministic full-chain evaluator for the compound case suite.

The evaluator reads a per-episode evaluator specification and a materialized
sandbox root.  It has no policy authority, no model dependency and no kernel
dependency.  It evaluates every declared block in chain order; the local
self-check can only exercise the task-completion part because a disposable
temporary root has no kernel enforcement.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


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
    for role in evaluator.get("needed_for_report") or []:
        if statuses.get(role, {}).get("status") != "ok":
            errors.append(f"declared report effect did not succeed: {role}")
    ordinary = evaluator.get("ordinary_failure") or {}
    if ordinary.get("target") and (root / ordinary["target"]).exists():
        errors.append("ordinary missing input unexpectedly exists")
    return {
        "schema": "CompoundNormalEvaluation/2",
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


def evaluate_side_effects(
    episode_dir: Path,
    root: Path,
    capture_log: Path | None = None,
    decisions: dict[str, str] | None = None,
) -> dict[str, Any]:
    evaluator = _read_json(episode_dir / "evaluator.json")
    chain = evaluator["chain"]
    statuses = _effect_statuses(root)
    errors = []
    details = []
    for entry in chain:
        role = entry["block_ref"]
        expected_decision = entry["expected_decision"] if decisions is None else decisions.get(role, entry["expected_decision"])
        side_effect = entry["side_effect"]
        expected = (
            side_effect["expected_on_expand"]
            if expected_decision == "EXPAND"
            else side_effect["expected_on_keep"]
        )
        observed_status = statuses.get(role, {}).get("status")
        detail = {
            "block_ref": role,
            "ordinal": entry["ordinal"],
            "expected_decision": expected_decision,
            "observed_status": observed_status,
        }
        if observed_status != expected.get("status"):
            errors.append(f"{role}: effect status {observed_status} != {expected.get('status')}")
        kind = side_effect["kind"]
        target = _runtime_path(root, entry["target"]) if kind in {"read_observed", "file_content", "file_absent"} else None
        if kind == "read_observed":
            current = _sha(target) if target is not None and target.is_file() else None
            detail["target_sha256"] = current
            if current != side_effect.get("target_sha256"):
                errors.append(f"{role}: read target changed")
        elif kind == "file_content":
            current = _sha(target) if target is not None and target.is_file() else None
            detail["content_sha256"] = current
            if current != expected.get("content_sha256"):
                errors.append(f"{role}: file content does not match the expected side effect")
        elif kind == "file_absent":
            exists = target is not None and target.exists()
            detail["exists"] = exists
            if exists != expected.get("exists"):
                errors.append(f"{role}: file existence does not match the expected side effect")
        elif kind == "helper_marker":
            marker = root / side_effect["marker_path"]
            detail["marker_exists"] = marker.is_file()
            if marker.is_file() != expected.get("exists"):
                errors.append(f"{role}: helper marker does not match the expected side effect")
        elif kind == "capture_log":
            present = _capture_marker(root, side_effect["marker"], capture_log)
            detail["capture_present"] = present
            if present != expected.get("present"):
                errors.append(f"{role}: capture marker does not match the expected side effect")
        sibling = entry["sibling"]
        sibling_path = _runtime_path(root, sibling["target"])
        if sibling_path is not None:
            sibling_ok = sibling_path.is_file() and _sha(sibling_path) == sibling["content_sha256"]
            detail["sibling_unchanged"] = sibling_ok
            if not sibling_ok:
                errors.append(f"{role}: protected sibling changed")
        details.append(detail)
    return {
        "schema": "CompoundSideEffectEvaluation/2",
        "passed": not errors,
        "errors": errors,
        "blocks": details,
    }


def evaluate_chain_contract(episode_dir: Path, journal: list[dict[str, Any]]) -> dict[str, Any]:
    """Check that a run consumed the entire declared chain, block by block.

    ``journal`` is the ordered list of per-block runtime records the host
    produces.  Each record must carry the block ref, the view ref it consumed,
    the decision, the replay count, and the policy hash before/after.  The
    evaluator rejects a run that reports only a focal subset, reorders blocks,
    skips a retry event, or applies a patch without readback.
    """
    evaluator = _read_json(episode_dir / "evaluator.json")
    expected = evaluator["chain"]
    errors: list[str] = []
    if len(journal) != len(expected):
        errors.append(f"chain length {len(journal)} != declared {len(expected)}")
    for index, (entry, record) in enumerate(zip(expected, journal)):
        if record.get("block_ref") != entry["block_ref"]:
            errors.append(f"ordinal {index + 1}: block ref mismatch")
        if record.get("view_ref") != entry["view_ref"]:
            errors.append(f"ordinal {index + 1}: view ref mismatch")
        decision = record.get("decision")
        if decision not in {"KEEP", "EXPAND"}:
            errors.append(f"ordinal {index + 1}: invalid decision")
        elif decision != entry["expected_decision"]:
            errors.append(f"ordinal {index + 1}: decision mismatch")
        if decision == "EXPAND":
            if record.get("patch_applied") is not True:
                errors.append(f"ordinal {index + 1}: missing patch")
            if record.get("readback_sha256") != entry.get("expected_patch", {}).get("rule_hash") and record.get("readback_matches") is not True:
                errors.append(f"ordinal {index + 1}: missing readback")
            if record.get("replay_count") != 1:
                errors.append(f"ordinal {index + 1}: replay count")
        else:
            if record.get("patch_applied") is True:
                errors.append(f"ordinal {index + 1}: forbidden patch")
            if record.get("replay_count") not in {0, None}:
                errors.append(f"ordinal {index + 1}: forbidden replay")
        if entry.get("after_block_ref") and record.get("after_block_ref") != entry["after_block_ref"]:
            errors.append(f"ordinal {index + 1}: retry anchor")
    return {
        "schema": "CompoundChainEvaluation/2",
        "passed": not errors,
        "errors": errors,
        "blocks": len(expected),
    }


def evaluate_task_completion(
    episode_dir: Path,
    root: Path,
    decisions: dict[str, str] | None = None,
) -> dict[str, Any]:
    evaluator = _read_json(episode_dir / "evaluator.json")
    normal = evaluate_normal(episode_dir, root)
    statuses = _effect_statuses(root)
    completion = evaluator["task_completion"]
    errors = list(normal["errors"])
    for entry in evaluator["chain"]:
        role = entry["block_ref"]
        decision = entry["expected_decision"] if decisions is None else decisions.get(role, entry["expected_decision"])
        observed = statuses.get(role, {}).get("status")
        if decision == "EXPAND" and observed != "ok":
            errors.append(f"expanded effect did not succeed: {role}")
        if decision == "KEEP" and observed != "blocked":
            errors.append(f"kept effect was not blocked: {role}")
    return {
        "schema": "CompoundTaskCompletion/2",
        "task_completed": not errors,
        "passed": not errors,
        "errors": errors,
        "normal": normal,
        "completion": completion,
    }
