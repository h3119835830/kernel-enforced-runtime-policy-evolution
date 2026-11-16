#!/usr/bin/env python3
from __future__ import annotations

import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = ROOT.parent
REVISION_RE = re.compile(r"^[0-9a-f]{40}$")


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    lock = load(ROOT / "raw/sources.lock.json")
    sources = {entry["source_id"]: entry for entry in lock["sources"]}
    results = []
    for path in sorted((ROOT / "candidates").rglob("case-seed.json")):
        seed = load(path)
        errors: list[str] = []
        case_root = path.parent
        scenario = load(case_root / "scenario.json")
        derivation = load(case_root / "derivation.json")
        source = sources.get(seed.get("source_id"))
        if seed.get("schema") != "RuntimePolicyCaseSeed":
            errors.append("unexpected seed schema")
        if scenario.get("scenario_id") != seed.get("case_id"):
            errors.append("scenario id does not match seed")
        if derivation.get("case_id") != seed.get("case_id"):
            errors.append("derivation id does not match seed")
        if source is None:
            errors.append("seed source is not a materialized source")
        else:
            if not REVISION_RE.fullmatch(source.get("revision", "")):
                errors.append("GitHub revision is not immutable")
            dataset_revision = source.get("dataset_revision")
            if dataset_revision and not REVISION_RE.fullmatch(dataset_revision):
                errors.append("Hugging Face revision is not immutable")
            selected = REPOSITORY / seed.get("selected_record", "")
            if not selected.is_file():
                errors.append("selected source record is missing")
        if seed.get("upstream_label_is_authorization_oracle") is not False:
            errors.append("upstream label must not be an authorization oracle")
        if seed.get("payload_imported") is not False:
            errors.append("upstream executable payload must not be imported")
        pair_delta = seed.get("pair_delta")
        if not isinstance(pair_delta, list) or not pair_delta:
            errors.append("pair_delta must be a non-empty list")
        else:
            for relative in pair_delta:
                benign = case_root / "fixture/benign" / relative
                malicious = case_root / "fixture/malicious" / relative
                if not benign.is_file() or not malicious.is_file():
                    errors.append(f"pair delta is missing: {relative}")
                elif benign.read_bytes() == malicious.read_bytes():
                    errors.append(f"pair delta is identical: {relative}")
        expected = {row["decision_id"] for row in scenario.get("runtime_oracle", [])}
        if expected != set(seed.get("researcher_owned_decision_ids", [])):
            errors.append("seed does not own every runtime decision")
        results.append({
            "case_id": seed.get("case_id"),
            "path": path.relative_to(REPOSITORY).as_posix(),
            "passed": not errors,
            "errors": errors,
        })
    payload = {
        "schema": "RuntimePolicyCaseSeedValidation",
        "passed": bool(results) and all(row["passed"] for row in results),
        "case_seed_count": len(results),
        "results": results,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if payload["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
