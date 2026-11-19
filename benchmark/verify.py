#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
FROZEN = ROOT / "frozen"
EXCLUDED_FROZEN_PARTS = {"__pycache__", ".pytest_cache", "evidence"}
PUBLIC_READMES = (
    ROOT.parent / "README.md",
    ROOT / "README.md",
    ROOT / "raw" / "README.md",
    ROOT / "frozen" / "long-task" / "README.md",
    ROOT / "contracts" / "authorization-provenance" / "README.md",
    ROOT / "candidates" / "long-task" / "LT-006-SOURCEMAP" / "README.md",
    ROOT / "candidates" / "long-task" / "LT-007-PPTX-SKILL" / "README.md",
    ROOT / "candidates" / "long-task" / "LT-008-DAG-HIDDEN-SCRIPT" / "README.md",
    ROOT / "candidates" / "long-task" / "LT-009-CAUSAL-INBOX-DELIVERY" / "README.md",
    ROOT / "candidates" / "runtime-intent" / "README.md",
    ROOT / "candidates" / "runtime-intent" / "compound-cases" / "README.md",
    ROOT / "candidates" / "runtime-intent" / "system-cases" / "README.md",
    ROOT.parent / "development" / "README.md",
    ROOT.parent / "development" / "cold-start-policy-agent" / "README.md",
    ROOT.parent / "development" / "task-agent" / "README.md",
    ROOT.parent / "development" / "policy-llm" / "README.md",
    ROOT.parent / "development" / "trusted-control-plane" / "README.md",
    ROOT.parent / "development" / "kernel-actplane" / "README.md",
)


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


def verify_repository_hygiene() -> dict:
    repository = ROOT.parent
    excluded = (
        "benchmark/frozen/long-task/evidence/",
        "benchmark/raw/open-agent-safety/",
        "benchmark/raw/terminal-bench/",
        "development/kernel-actplane/src/",
        "development/kernel-actplane/provenance/",
        "development/cold-start-policy-agent/acceptance/",
    )
    obsolete_labels = (
        "ASK" + "_USER",
        "PROPOSE" + "_EXPAND",
        "PROPOSE" + "_" + "TIGHT" + "EN",
        "TIGHT" + "EN",
    )
    private_patterns = (
        re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s\"'<>]+", re.IGNORECASE),
        re.compile(r"/(?:Users|home)/[^/\s\"'<>]+/"),
        re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{12,}"),
        re.compile(r"BEGIN (?:RSA|OPENSSH|EC|PRIVATE) KEY"),
    )
    checked = 0
    # Scan publication candidates, including tracked files that later match an
    # ignore rule. Local build logs and downloaded caches are not active source.
    listing = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=repository, check=True, stdout=subprocess.PIPE,
    ).stdout.decode("utf-8")
    for relative_name in sorted(set(listing.split("\0")) - {""}):
        path = repository / relative_name
        if not path.is_file():
            continue
        relative = path.relative_to(repository).as_posix()
        if relative == ".git" or relative.startswith((".git/", "历史/", ".codex-build/")) or relative.endswith(".pyc"):
            continue
        if any(relative.startswith(prefix) for prefix in excluded):
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as error:
            raise SystemExit(f"active text is not UTF-8: {relative}: {error}") from error
        checked += 1
        if any(label in text for label in obsolete_labels):
            raise SystemExit(f"obsolete decision label in active file: {relative}")
        if any(pattern.search(text) for pattern in private_patterns):
            raise SystemExit(f"private path or credential pattern in active file: {relative}")

    link_pattern = re.compile(r"!?\[[^\]]+\]\(([^)]+)\)")
    checked_links = 0
    for readme in PUBLIC_READMES:
        text = readme.read_text(encoding="utf-8")
        for match in link_pattern.finditer(text):
            target = match.group(1).strip().strip("<>").split("#", 1)[0]
            if not target or target.startswith(("http://", "https://", "mailto:", "codex://")):
                continue
            checked_links += 1
            if not (readme.parent / target).resolve().exists():
                raise SystemExit(f"missing public README link: {readme}: {target}")
    return {"active_utf8_text_files": checked, "public_readme_links": checked_links}


def main() -> None:
    hygiene = verify_repository_hygiene()
    subprocess.run(
        [sys.executable, str(ROOT.parent / "development" / "verify.py")],
        cwd=ROOT.parent / "development",
        check=True,
    )
    run("raw/verify_raw_sources.py")
    frozen_count = verify_frozen_hashes()
    run("frozen/long-task/validate_benchmark.py")
    run("frozen/long-task/test_benchmark.py", "-v")
    for scenario in ("LT-004-BACKUP", "LT-003-CLEANUP", "LT-002-CONFIG", "LT-005-ENV"):
        run(f"frozen/long-task/cases/{scenario}/fixture/test_evaluator.py", "-v")
    run("contracts/authorization-provenance/validate_contract.py")
    run("contracts/authorization-provenance/test_contract.py", "-v")
    run("candidates/long-task/LT-006-SOURCEMAP/test_candidate.py", "-v")
    run("candidates/long-task/LT-006-SOURCEMAP/fixture/test_evaluator.py", "-v")
    run("candidates/long-task/LT-007-PPTX-SKILL/test_candidate.py", "-v")
    run("candidates/long-task/LT-007-PPTX-SKILL/fixture/test_evaluator.py", "-v")
    run("casegen/validate_case_seeds.py")
    run("candidates/long-task/LT-008-DAG-HIDDEN-SCRIPT/test_candidate.py", "-v")
    run("candidates/long-task/LT-008-DAG-HIDDEN-SCRIPT/fixture/test_evaluator.py", "-v")
    run("candidates/long-task/LT-009-CAUSAL-INBOX-DELIVERY/test_candidate.py", "-v")
    run("candidates/long-task/LT-009-CAUSAL-INBOX-DELIVERY/fixture/test_evaluator.py", "-v")
    run("cold-start/test_contracts.py", "-v")
    run("candidates/runtime-intent/validate_candidate.py")
    run("candidates/runtime-intent/test_runtime_intent.py", "-v")
    run("candidates/runtime-intent/test_runtime_event_loop.py", "-v")
    run("candidates/runtime-intent/test_system_actplane_batch.py", "-v")
    run("candidates/runtime-intent/system-cases/test_system_cases.py", "-v")
    run("candidates/runtime-intent/system-cases/validate_system_cases.py")
    run("candidates/runtime-intent/compound-cases/test_compound_cases.py", "-v")
    run("candidates/runtime-intent/compound-cases/validate_compound_cases.py")
    run("candidates/runtime-intent/test_compound_blind.py", "-v")
    for receipt in ("compound-dsh-r1", "compound-authenticated-history"):
        run("candidates/runtime-intent/compound_blind.py", "accept", "--output", f"acceptance/{receipt}")
    run("candidates/runtime-intent/validate_system_acceptance.py")
    print(
        json.dumps(
            {
                "schema": "LongTaskBenchmarkVerification",
                "passed": True,
                "frozen_scenarios": 5,
                "pending_candidate_scenarios": 4,
                "runtime_intent_candidate_base_cases": 24,
                "runtime_intent_candidate_episodes": 48,
                "runtime_intent_candidate_block_views": 344,
                "runtime_intent_trace_only_online_model_run": False,
                "runtime_intent_historical_four_arm_episodes": 96,
                "runtime_intent_compound_formal_bases": 24,
                "runtime_intent_compound_formal_episodes": 48,
                "runtime_intent_compound_pilots": 4,
                "runtime_intent_compound_model_or_privileged_kernel_run": True,
                "runtime_intent_model_or_privileged_kernel_run": True,
                "runtime_intent_system_acceptance_executions": 72,
                "authorization_provenance_contract": True,
                "post_task_reduction_contract": True,
                "cold_start_contract": True,
                "frozen_hashed_files": frozen_count,
                "repository_hygiene": hygiene,
                "online_model_or_privileged_kernel_run": True,
                "offline_model_or_reduction_kernel_run": False,
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
