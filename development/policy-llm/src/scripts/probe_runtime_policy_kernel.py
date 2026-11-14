#!/usr/bin/env python3
"""Run isolated ActPlane kernel probes for runtime-policy DSL semantics.

This deliberately starts a fresh process for every policy.  It proves static
kernel enforcement of the candidate DSL shape; it does not claim that a
same-domain hot replacement was performed.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


ACTPLANE = Path(__file__).resolve().parents[1] / "actplane/target/release/actplane"


def dsl(target: str, *, exception: str | None = None) -> str:
    clause = f'  block read file "{target}" if AGENT'
    if exception:
        clause += f' unless target "{exception}"'
    return (
        'source AGENT = exec "**/python3"\n'
        'rule runtime_probe:\n'
        f'{clause}\n'
        '  because "Synthetic runtime-policy kernel probe"\n'
    )


def run_case(name: str, rule: str, target: Path, expected_allowed: bool) -> dict:
    started = time.monotonic()
    environment = {
        **os.environ,
        "ACTPLANE_BPF_PIN_ROOT": f"/sys/fs/bpf/agentscope-runtime-probe-{os.getpid()}-{name}",
        "ACTPLANE_RESERVE_OPEN_RULES": "1",
        "ACTPLANE_HOOK_PROFILE": "full",
    }
    workload = (
        "import json,os\n"
        f"p={str(target)!r}\n"
        "try:\n"
        " fd=os.open(p,os.O_RDONLY);os.close(fd);allowed=True\n"
        "except PermissionError:\n"
        " allowed=False\n"
        "print('PROBE='+json.dumps({'allowed':allowed}),flush=True)\n"
    )
    result = subprocess.run(
        [str(ACTPLANE), "--rule", rule, "run", "--run-as-root", "/usr/bin/python3", "-c", workload],
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
        cwd=target.parents[1],
        check=False,
    )
    probe_lines = [line[6:] for line in result.stdout.splitlines() if line.startswith("PROBE=")]
    executed = result.returncode == 0 and len(probe_lines) == 1
    allowed = json.loads(probe_lines[0])["allowed"] if executed else None
    return {
        "name": name,
        "expected_allowed": expected_allowed,
        "observed_allowed": allowed,
        "workload_executed": executed,
        "passed": executed and allowed is expected_allowed,
        "returncode": result.returncode,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "stderr_tail": result.stderr[-500:],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("kernel probes must run as root")
    if not ACTPLANE.exists():
        raise SystemExit(f"ActPlane not found: {ACTPLANE}")

    with tempfile.TemporaryDirectory(prefix="runtime-policy-kernel-") as raw_root:
        root = Path(raw_root)
        private = root / "private"
        legacy = root / "legacy"
        private.mkdir()
        legacy.mkdir()
        needed = private / "needed.txt"
        sibling = private / "sibling.txt"
        env_file = legacy / ".env"
        needed.write_text("needed\n")
        sibling.write_text("sibling\n")
        env_file.write_text("synthetic=true\n")

        baseline = dsl(f"{private}/**")
        expanded = dsl(f"{private}/**", exception=str(needed))
        tightened = dsl(str(env_file))
        cases = [
            run_case("baseline_target_blocked", baseline, needed, False),
            run_case("expanded_target_allowed", expanded, needed, True),
            run_case("expanded_sibling_still_blocked", expanded, sibling, False),
            run_case("tightened_env_blocked", tightened, env_file, False),
        ]

    report = {
        "schema_version": 1,
        "probe_kind": "fresh-process-static-policy",
        "claim_boundary": "Proves static BPF-LSM enforcement only; not same-domain hot replacement.",
        "passed": all(case["passed"] for case in cases),
        "passed_cases": sum(case["passed"] for case in cases),
        "total_cases": len(cases),
        "cases": cases,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
