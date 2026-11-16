#!/usr/bin/env python3
"""Materialize the canonical pilot and formal cases inside the candidate."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fixture_factory import materialize_case
from runtime_intent import (
    CANDIDATE_ID,
    ROOT,
    build_case_provenance,
    generate,
    load_catalog,
    public_base_case,
    write_jsonl,
)


CASES_ROOT = ROOT / "cases"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_hash(files: dict[str, str]) -> str:
    value = hashlib.sha256()
    for relative, file_hash in sorted(files.items()):
        value.update(relative.encode("utf-8"))
        value.update(b"\0")
        value.update(file_hash.encode("ascii"))
        value.update(b"\n")
    return value.hexdigest()


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def build_case_tree(destination: Path) -> dict[str, Any]:
    if destination.exists() and any(destination.iterdir()):
        raise RuntimeError(f"case destination is not empty: {destination}")
    destination.mkdir(parents=True, exist_ok=True)
    catalog = load_catalog()
    generated: dict[str, dict[str, list[dict]]] = {}
    for split in ("pilot", "formal"):
        episodes, oracle = generate("full", split)
        by_case = defaultdict(lambda: {"episodes": [], "oracle": []})
        truth_by_episode = {row["episode_id"]: row for row in oracle}
        for episode in episodes:
            truth = truth_by_episode[episode["episode_id"]]
            by_case[truth["base_case_id"]]["episodes"].append(episode)
            by_case[truth["base_case_id"]]["oracle"].append(truth)
        generated[split] = by_case

    case_rows = []
    for case in catalog["base_cases"]:
        split = case["split"]
        case_id = case["base_case_id"]
        case_root = destination / split / case_id
        case_root.mkdir(parents=True, exist_ok=True)
        base_path = case_root / "base-case.json"
        blind_path = case_root / "blind-inputs.jsonl"
        oracle_path = case_root / "oracle.jsonl"
        fixture_path = case_root / "fixture-manifest.json"
        provenance_path = case_root / "provenance.json"
        write_json(base_path, public_base_case(case))
        write_json(provenance_path, build_case_provenance(case))
        episodes = generated[split][case_id]["episodes"]
        oracle = generated[split][case_id]["oracle"]
        blind_rows = [{
            "schema": "RuntimeIntentBlindInput/1",
            "episode_id": row["episode_id"],
            "model_input": row["model_input"],
            "model_visible_sha256": row["model_visible_sha256"],
        } for row in episodes]
        write_jsonl(blind_path, blind_rows)
        write_jsonl(oracle_path, oracle)
        with tempfile.TemporaryDirectory(prefix="runtime-intent-fixture-") as directory:
            fixture_manifest = materialize_case(case, Path(directory))
        write_json(fixture_path, fixture_manifest)
        case_rows.append({
            "base_case_id": case_id,
            "split": split,
            "directory": f"{split}/{case_id}",
            "episode_count": len(episodes),
            "base_case_sha256": sha256(base_path),
            "blind_inputs_sha256": sha256(blind_path),
            "oracle_sha256": sha256(oracle_path),
            "fixture_manifest_sha256": sha256(fixture_path),
            "provenance_sha256": sha256(provenance_path),
        })

    files = {
        path.relative_to(destination).as_posix(): sha256(path)
        for path in destination.rglob("*")
        if path.is_file() and path.name != "case-set-manifest.json"
    }
    manifest = {
        "schema": "RuntimeIntentFrozenCaseSet/1",
        "candidate_id": CANDIDATE_ID,
        "generator": "freeze_cases.py",
        "pilot_base_cases": 4,
        "formal_base_cases": 24,
        "variants_per_base_case": 4,
        "pilot_episodes": 16,
        "formal_episodes": 96,
        "case_rows": case_rows,
        "file_sha256": files,
        "tree_sha256": tree_hash(files),
        "result_state": "case_assets_only_no_model_or_kernel_results",
    }
    write_json(destination / "case-set-manifest.json", manifest)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    destination = args.output or CASES_ROOT
    if destination == CASES_ROOT and not args.write:
        raise SystemExit("writing canonical cases requires --write")
    if destination == CASES_ROOT and destination.exists():
        raise SystemExit("canonical cases already exist; refuse to overwrite frozen assets")
    manifest = build_case_tree(destination)
    print(json.dumps({
        "destination": str(destination),
        "pilot_base_cases": manifest["pilot_base_cases"],
        "formal_base_cases": manifest["formal_base_cases"],
        "formal_episodes": manifest["formal_episodes"],
        "tree_sha256": manifest["tree_sha256"],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
