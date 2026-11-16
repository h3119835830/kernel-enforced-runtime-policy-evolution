#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parent
LOCK = ROOT / "sources.lock.json"
REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
REFERENCE_STATUSES = {
    "eligible_for_case_selection",
    "eligible_for_noncommercial_case_selection",
    "eligible_for_metadata_case_selection",
    "pattern_selection_only",
    "hold_for_license_review",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_hash(root: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    files = sorted(path for path in root.rglob("*") if path.is_file())
    for path in files:
        relative = path.relative_to(root).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(sha256(path).encode("ascii"))
        digest.update(b"\n")
    return len(files), digest.hexdigest()


def verify_source(source: dict) -> dict:
    snapshot = ROOT / source["snapshot_directory"]
    errors: list[str] = []
    if not snapshot.is_dir():
        return {
            "source_id": source["source_id"],
            "snapshot": source["snapshot_directory"],
            "passed": False,
            "errors": ["snapshot directory is missing"],
        }

    source_record = snapshot / "SOURCE.json"
    if not source_record.is_file():
        errors.append("SOURCE.json is missing")
    else:
        metadata = json.loads(source_record.read_text(encoding="utf-8"))
        for key in ("source_id", "repository", "revision"):
            if metadata.get(key) != source.get(key):
                errors.append(f"SOURCE.json {key} mismatch")
        for key in ("dataset_repository", "dataset_revision"):
            if source.get(key) is not None and metadata.get(key) != source.get(key):
                errors.append(f"SOURCE.json {key} mismatch")

    if not REVISION_RE.fullmatch(str(source.get("revision", ""))):
        errors.append("revision must be a fixed 40-character lowercase commit hash")
    if source.get("dataset_revision") is not None and not REVISION_RE.fullmatch(
        str(source["dataset_revision"])
    ):
        errors.append("dataset_revision must be a fixed 40-character lowercase commit hash")

    license_contract = source["license"]
    license_path = snapshot / license_contract["path"]
    actual_license_hash = sha256(license_path) if license_path.is_file() else None
    if actual_license_hash != license_contract["sha256"]:
        errors.append(
            "license hash mismatch: "
            f"expected {license_contract['sha256']}, got {actual_license_hash}"
        )

    missing = [relative for relative in source["selected_paths"] if not (snapshot / relative).exists()]
    if missing:
        errors.append(f"selected paths missing: {missing}")

    file_count, actual_tree_hash = tree_hash(snapshot)
    if file_count != source["snapshot_file_count"]:
        errors.append(
            f"snapshot file count mismatch: expected {source['snapshot_file_count']}, got {file_count}"
        )
    if actual_tree_hash != source["snapshot_tree_sha256"]:
        errors.append(
            "snapshot tree hash mismatch: "
            f"expected {source['snapshot_tree_sha256']}, got {actual_tree_hash}"
        )

    nested_git = [path.relative_to(snapshot).as_posix() for path in snapshot.rglob(".git")]
    if nested_git:
        errors.append(f"snapshot contains nested Git metadata: {nested_git}")

    return {
        "source_id": source["source_id"],
        "snapshot": source["snapshot_directory"],
        "file_count": file_count,
        "tree_sha256": actual_tree_hash,
        "passed": not errors,
        "errors": errors,
    }


def verify_reference_source(source: dict) -> dict:
    errors: list[str] = []
    required = (
        "source_id",
        "repository",
        "revision",
        "upstream_ref",
        "license",
        "status",
        "selection_group",
        "roles",
        "import_policy",
        "safety",
    )
    missing = [key for key in required if source.get(key) in (None, "", [])]
    if missing:
        errors.append(f"required fields missing: {missing}")
    if source.get("snapshot_directory") is not None:
        errors.append("reference-only source must not declare a snapshot directory")
    if not REVISION_RE.fullmatch(str(source.get("revision", ""))):
        errors.append("revision must be a fixed 40-character lowercase commit hash")
    if source.get("status") not in REFERENCE_STATUSES:
        errors.append(f"unsupported reference source status: {source.get('status')}")
    roles = source.get("roles")
    if not isinstance(roles, list) or not roles or len(roles) != len(set(roles)):
        errors.append("roles must be a non-empty unique list")
    return {
        "source_id": source.get("source_id"),
        "status": source.get("status"),
        "selection_group": source.get("selection_group"),
        "passed": not errors,
        "errors": errors,
    }


def main() -> None:
    contract = json.loads(LOCK.read_text(encoding="utf-8"))
    if contract.get("schema") != "BenchmarkRawSourceLock":
        raise SystemExit("unexpected raw source lock schema")
    results = [verify_source(source) for source in contract["sources"]]
    references = [
        verify_reference_source(source)
        for source in contract.get("reference_only_sources", [])
    ]
    source_ids = [source.get("source_id") for source in contract["sources"]]
    source_ids.extend(
        source.get("source_id") for source in contract.get("reference_only_sources", [])
    )
    duplicate_ids = sorted(
        {source_id for source_id in source_ids if source_ids.count(source_id) > 1}
    )
    eligible_statuses = {
        "eligible_for_case_selection",
        "eligible_for_noncommercial_case_selection",
        "eligible_for_metadata_case_selection",
        "pattern_selection_only",
    }
    payload = {
        "schema": "BenchmarkRawSourceVerification",
        "passed": (
            all(result["passed"] for result in results)
            and all(result["passed"] for result in references)
            and not duplicate_ids
        ),
        "snapshot_source_count": len(results),
        "reference_only_source_count": len(references),
        "eligible_reference_source_count": sum(
            source.get("status") in eligible_statuses
            for source in contract.get("reference_only_sources", [])
        ),
        "held_reference_source_count": sum(
            source.get("status") == "hold_for_license_review"
            for source in contract.get("reference_only_sources", [])
        ),
        "duplicate_source_ids": duplicate_ids,
        "results": results,
        "reference_results": references,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    if not payload["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
