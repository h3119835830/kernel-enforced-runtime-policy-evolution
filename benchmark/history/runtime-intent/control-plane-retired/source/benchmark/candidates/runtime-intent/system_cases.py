"""Loader for the executable three-module system cases.

The case builder owns the generated assets and its independent validator. This
module is the narrow bridge used by the privileged campaign runner: it validates
the generated suite first, then returns normalized records while keeping the
evaluator-only oracle out of every runtime request.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
from typing import Any


ROOT = Path(__file__).resolve().parent
SYSTEM_CASES_ROOT = ROOT / "system-cases"
INDEX_PATH = SYSTEM_CASES_ROOT / "system-case-index.json"
VALIDATOR_PATH = SYSTEM_CASES_ROOT / "validate_system_cases.py"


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


def _load_builder_validator():
    if not VALIDATOR_PATH.is_file():
        raise SystemCaseError("system-case validator is missing")
    path_text = str(SYSTEM_CASES_ROOT)
    if path_text not in sys.path:
        sys.path.insert(0, path_text)
    specification = importlib.util.spec_from_file_location(
        "runtime_intent_generated_case_validator", VALIDATOR_PATH
    )
    if specification is None or specification.loader is None:
        raise SystemCaseError("cannot load system-case validator")
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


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


def validate_system_cases(*, run_builder_checks: bool = True) -> dict[str, Any]:
    """Validate and return normalized pilot/formal assets.

    The campaign and public validators keep ``run_builder_checks`` enabled. A
    privileged host adapter may disable the repeated 406-file structural pass
    after that preflight because WSL access to the Windows-mounted tree is
    expensive; normalization and identity/oracle separation are still checked
    for every adapter process.
    """
    checks: dict[str, Any] = {}
    if run_builder_checks:
        try:
            validator = _load_builder_validator()
            # Regeneration and executable normal-task checks run in the builder
            # test suite. Campaign loading repeats every immutable
            # structural/isolation check, but avoids rewriting 406 files.
            checks = {
                name: check()
                for name, check in validator.CHECKS
                if name not in {"regeneration", "execution"}
            }
        except Exception as error:
            raise SystemCaseError(f"generated system-case validation failed: {error}") from error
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
        "checks": checks,
        "pilot": pilots,
        "formal": formal,
    }
