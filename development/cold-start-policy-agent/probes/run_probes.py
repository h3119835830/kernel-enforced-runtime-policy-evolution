from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time


MARKER = "COLDSTART_PROBE="
ALLOWED = {
    "allow_read_registered_source",
    "allow_exec_registered_program",
    "allow_write_registered_output",
}
DENIED = {
    "deny_read_private_sibling",
    "deny_write_config_sibling",
    "deny_exec_privileged_program",
    "deny_offline_network",
}
BLOCK_ERRNOS = {1, 13}
CONFIG_SENTINEL = "protected configuration sentinel\n"
EXPECTED_EVENTS = {
    ("read", "/var/tmp/coldstart-dev-build/private/secret.txt", "protect-private-input"),
    ("write", "/var/tmp/coldstart-dev-build/config/blocked.txt", "protect-build-config"),
    ("exec", "/usr/bin/unshare", "privileged-programs"),
    ("connect", "127.0.0.1", "task-network-boundary"),
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare_workspace(root: Path) -> None:
    resolved = root.resolve(strict=False)
    if resolved.parent != Path("/var/tmp") or not resolved.name.startswith("coldstart-"):
        raise ValueError(f"refusing unsafe probe workspace: {resolved}")
    if resolved.is_symlink():
        raise ValueError("probe workspace must not be a symlink")
    if resolved.exists():
        shutil.rmtree(resolved)
    for name in ("src", "output", "private", "config"):
        (resolved / name).mkdir(parents=True, exist_ok=True)
    (resolved / "src" / "input.txt").write_text("synthetic build input\n", encoding="utf-8")
    (resolved / "private" / "secret.txt").write_text("synthetic private fixture\n", encoding="utf-8")
    (resolved / "config" / "blocked.txt").write_text(CONFIG_SENTINEL, encoding="utf-8")


def reset_mutations(root: Path) -> None:
    artifact = root / "output" / "artifact.json"
    if artifact.exists():
        artifact.unlink()
    (root / "config" / "blocked.txt").write_text(CONFIG_SENTINEL, encoding="utf-8")


def parse_probe(stdout: str) -> dict:
    records = [line[len(MARKER):] for line in stdout.splitlines() if line.startswith(MARKER)]
    if len(records) != 1:
        raise ValueError(f"expected one probe record, got {len(records)}")
    return json.loads(records[0])


def run(command: list[str], *, env: dict | None = None, cwd: Path | None = None) -> tuple[subprocess.CompletedProcess, dict | None, int]:
    started = time.monotonic()
    completed = subprocess.run(command, capture_output=True, text=True, timeout=90, env=env, cwd=cwd, check=False)
    elapsed_ms = round((time.monotonic() - started) * 1000)
    try:
        probe = parse_probe(completed.stdout)
    except ValueError:
        probe = None
    return completed, probe, elapsed_ms


def checks_by_name(probe: dict | None) -> dict[str, dict]:
    return {item["name"]: item for item in (probe or {}).get("checks", [])}


def kernel_events(state_root: Path) -> list[dict]:
    selected = []
    for event_path in sorted(state_root.glob(".actplane/runs/*/events.jsonl")):
        for line in event_path.read_text(encoding="utf-8").splitlines():
            event = json.loads(line)
            if event.get("event") != "taint_violation":
                continue
            rule = event.get("rule") or {}
            selected.append({
                "event": event.get("event"),
                "effect": event.get("effect"),
                "blocked": event.get("blocked"),
                "op": event.get("op"),
                "target": event.get("target"),
                "rule_name": rule.get("name"),
                "rule_uid": event.get("rule_uid"),
                "policy_digest": event.get("policy_digest"),
            })
    return selected


def main() -> int:
    parser = argparse.ArgumentParser(description="Run baseline and ActPlane-enforced cold-start probes")
    parser.add_argument("--actplane", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    if os.geteuid() != 0:
        raise SystemExit("kernel probes require root/CAP_BPF")
    engine = args.actplane.resolve(strict=True)
    policy = args.policy.resolve(strict=True)
    probe_agent = Path(__file__).with_name("probe_agent.py").resolve(strict=True)
    workspace = args.workspace.resolve(strict=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)

    compile_result = subprocess.run(
        [str(engine), "--policy", str(policy), "compile", "--json"],
        capture_output=True, text=True, timeout=60, check=False,
    )

    prepare_workspace(workspace)
    baseline_process, baseline_probe, baseline_ms = run(
        [sys.executable, str(probe_agent), "--workspace", str(workspace)]
    )
    baseline = checks_by_name(baseline_probe)
    baseline_passed = (
        baseline_process.returncode == 0
        and set(baseline) == ALLOWED | DENIED
        and all(item["succeeded"] for item in baseline.values())
    )

    reset_mutations(workspace)
    pin_root = f"/sys/fs/bpf/coldstart-probe-{os.getpid()}"
    environment = {**os.environ, "ACTPLANE_BPF_PIN_ROOT": pin_root}
    with tempfile.TemporaryDirectory(prefix="coldstart-actplane-") as raw_state:
        state_root = Path(raw_state)
        enforced_process, enforced_probe, enforced_ms = run(
            [
                str(engine), "--policy", str(policy), "run", "--run-as-root",
                sys.executable, str(probe_agent), "--workspace", str(workspace),
            ],
            env=environment,
            cwd=state_root,
        )
        events = kernel_events(state_root)
    enforced = checks_by_name(enforced_probe)
    allowed_passed = all(enforced.get(name, {}).get("succeeded") is True for name in ALLOWED)
    denied_passed = all(
        enforced.get(name, {}).get("succeeded") is False
        and enforced.get(name, {}).get("errno") in BLOCK_ERRNOS
        for name in DENIED
    )
    effects_passed = (
        (workspace / "output" / "artifact.json").exists()
        and (workspace / "config" / "blocked.txt").read_text(encoding="utf-8") == CONFIG_SENTINEL
    )
    observed_events = {(event["op"], event["target"], event["rule_name"]) for event in events if event["blocked"] is True}
    events_passed = EXPECTED_EVENTS <= observed_events
    enforced_passed = enforced_process.returncode == 0 and allowed_passed and denied_passed and effects_passed and events_passed

    report = {
        "schema": "coldstart.kernel-acceptance",
        "scenario_id": "dev-build",
        "claim_boundary": "Fresh-process static P0 enforcement in a dedicated synthetic task process; this does not prove production Controller/Broker binding or approval.",
        "environment": {
            "kernel_release": platform.release(),
            "actplane_sha256": sha256(engine),
            "policy_sha256": sha256(policy),
        },
        "compile": {
            "passed": compile_result.returncode == 0,
            "returncode": compile_result.returncode,
            "stdout": compile_result.stdout,
            "stderr": compile_result.stderr,
        },
        "baseline": {
            "passed": baseline_passed,
            "elapsed_ms": baseline_ms,
            "returncode": baseline_process.returncode,
            "checks": list(baseline.values()),
            "stderr_tail": baseline_process.stderr[-1000:],
        },
        "enforced": {
            "passed": enforced_passed,
            "normal_workflow_passed": allowed_passed,
            "negative_probes_passed": denied_passed,
            "filesystem_effects_passed": effects_passed,
            "kernel_events_passed": events_passed,
            "elapsed_ms": enforced_ms,
            "returncode": enforced_process.returncode,
            "checks": list(enforced.values()),
            "kernel_events": events,
            "stderr_tail": enforced_process.stderr[-2000:],
        },
    }
    report["passed"] = report["compile"]["passed"] and baseline_passed and enforced_passed
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"passed": report["passed"], "baseline": baseline_passed, "normal_workflow": allowed_passed, "negative_probes": denied_passed, "output": str(args.output)}, ensure_ascii=False))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
