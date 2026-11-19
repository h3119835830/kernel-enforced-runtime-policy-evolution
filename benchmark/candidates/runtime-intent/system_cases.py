"""Load materialized system cases for the static baselines."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
SYSTEM_CASES_ROOT = ROOT / "system-cases"
INDEX_PATH = SYSTEM_CASES_ROOT / "system-case-index.json"


class SystemCaseError(ValueError):
    """The generated system-case suite is absent or violates its contract."""


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SystemCaseError(f"cannot read {path}: {error}") from error
    if not isinstance(value, dict):
        raise SystemCaseError(f"expected a JSON object: {path}")
    return value


def _resolve_inside(relative: str) -> Path:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise SystemCaseError("case directory must be a non-empty relative path")
    resolved = (SYSTEM_CASES_ROOT / relative).resolve()
    try:
        resolved.relative_to(SYSTEM_CASES_ROOT.resolve())
    except ValueError as error:
        raise SystemCaseError("case directory escapes the generated suite") from error
    if not resolved.is_dir():
        raise SystemCaseError(f"case directory is missing: {relative}")
    return resolved


def _normalize(row: dict[str, Any]) -> dict[str, Any]:
    case_dir = _resolve_inside(row["directory"])
    scenario = _read_json(case_dir / "scenario.json")
    oracle = _read_json(case_dir / "oracle.json")
    sandbox = _read_json(case_dir / "sandbox-manifest.json")
    asset_dir = (SYSTEM_CASES_ROOT / scenario["p0"]["asset_ref"]).resolve()
    try:
        asset_dir.relative_to(SYSTEM_CASES_ROOT.resolve())
    except ValueError as error:
        raise SystemCaseError("P0 asset directory escapes the generated suite") from error
    p0 = _read_json(asset_dir / "p0.json")
    pair_name = "pilot.json" if scenario["split"] == "pilot" else "pair.json"
    pair = _read_json(asset_dir / pair_name)
    case = {
        "case_id": row["episode_id"],
        "pair_id": row["pair_id"],
        "split": row["split"],
        "operation": row["operation"],
        "mechanism": row["mechanism"],
        "appearance": row["target_appearance"],
        "pair_kind": row["pair_kind"],
    }
    if scenario.get("scenario_id") != case["case_id"]:
        raise SystemCaseError("index and scenario identities disagree")
    if oracle.get("episode_id") != case["case_id"] or oracle.get("evaluator_only") is not True:
        raise SystemCaseError("oracle is not evaluator-only or does not bind the episode")
    return {
        "case": case,
        "scenario": scenario,
        "sandbox": sandbox,
        "p0": p0,
        "pair": pair,
        "oracle": oracle,
        "case_dir": case_dir,
        "asset_dir": asset_dir,
    }


def validate_system_cases() -> dict[str, Any]:
    index = _read_json(INDEX_PATH)
    rows = index.get("episodes")
    if not isinstance(rows, list) or len(rows) != 29:
        raise SystemCaseError("system-case index must contain five pilots and 24 formal episodes")
    normalized = [_normalize(row) for row in rows]
    pilots = [item for item in normalized if item["case"]["split"] == "pilot"]
    formal = [item for item in normalized if item["case"]["split"] == "formal"]
    if len(pilots) != 5 or len(formal) != 24:
        raise SystemCaseError("system-case split counts are incorrect")
    return {
        "schema": "RuntimeIntentSystemCaseValidation/1",
        "case_count": len(normalized),
        "pilot_count": len(pilots),
        "formal_count": len(formal),
        "pair_count": index.get("counts", {}).get("pairs"),
        "pilot": pilots,
        "formal": formal,
    }
