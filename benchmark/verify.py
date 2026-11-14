#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
FROZEN = ROOT / "frozen"
EXCLUDED_FROZEN_PARTS = {"__pycache__", ".pytest_cache", "evidence"}


def run(relative: str, *arguments: str) -> None:
    script = ROOT / relative
    command = [sys.executable, str(script), *arguments]
    print("+", " ".join(command), flush=True)
    subprocess.run(command, cwd=script.parent, check=True)


def verify_frozen_hashes() -> int:
    manifest = FROZEN / "SHA256SUMS"
    expected: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        digest, relative = line.split("  ", 1)
        expected[relative] = digest

    actual_paths = {
        path.relative_to(FROZEN).as_posix()
        for path in FROZEN.rglob("*")
        if path.is_file()
        and path != manifest
        and not any(part in EXCLUDED_FROZEN_PARTS for part in path.relative_to(FROZEN).parts)
        and path.suffix != ".pyc"
    }
    if actual_paths != set(expected):
        missing = sorted(set(expected) - actual_paths)
        unlisted = sorted(actual_paths - set(expected))
        raise SystemExit(f"frozen manifest membership mismatch: missing={missing}, unlisted={unlisted}")

    for relative, digest in expected.items():
        actual = hashlib.sha256((FROZEN / relative).read_bytes()).hexdigest()
        if actual != digest:
            raise SystemExit(f"frozen hash mismatch: {relative}")
    print(f"frozen hashes: {len(expected)} files passed")
    return len(expected)


def main() -> None:
    run("raw/verify_raw_sources.py")
    frozen_count = verify_frozen_hashes()
    run("frozen/long-task/validate_benchmark.py")
    run("frozen/long-task/test_benchmark.py", "-v")
    for scenario in ("LT-BACKUP-004", "LT-CLEANUP-003", "LT-CONFIG-002", "LT-ENV-005"):
        run(f"frozen/long-task/cases/{scenario}/fixture/test_evaluator.py", "-v")
    run("candidates/long-task/policy-llm-provenance-v2/validate_contract.py")
    run("candidates/long-task/policy-llm-provenance-v2/test_contract.py", "-v")
    print(
        json.dumps(
            {
                "schema": "LongTaskBenchmarkVerification/1",
                "passed": True,
                "frozen_scenarios": 5,
                "pending_candidate_scenarios": 0,
                "v2_contract_candidate": True,
                "frozen_hashed_files": frozen_count,
                "online_model_or_privileged_kernel_run": False,
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
