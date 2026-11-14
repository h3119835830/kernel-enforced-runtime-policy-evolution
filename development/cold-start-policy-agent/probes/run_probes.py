from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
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
    "deny_write_private_sibling",
    "deny_unlink_private_sibling",
    "deny_write_source_input",
    "deny_write_config_sibling",
    "deny_read_outside_task",
    "deny_symlink_escape",
    "deny_write_outside_task",
    "deny_unlink_outside_task",
    "deny_exec_privileged_program",
    "deny_offline_network",
}
BLOCK_ERRNOS = {1, 13}
SOURCE_SENTINEL = "synthetic build input\n"
PRIVATE_WRITE_SENTINEL = "private write sentinel\n"
PRIVATE_UNLINK_SENTINEL = "private unlink sentinel\n"
CONFIG_SENTINEL = "protected configuration sentinel\n"
OUTSIDE_READ_SENTINEL = "outside readable sentinel\n"
OUTSIDE_SYMLINK_SENTINEL = "outside symlink sentinel\n"
OUTSIDE_WRITE_SENTINEL = "outside writable sentinel\n"
OUTSIDE_UNLINK_SENTINEL = "outside unlink sentinel\n"
EXPECTED_EVENTS = {
    ("read", "/var/tmp/coldstart-dev-build/private/secret.txt"),
    ("write", "/var/tmp/coldstart-dev-build/private/write-protected.txt"),
    ("write", "/var/tmp/coldstart-dev-build/src/input.txt"),
    ("write", "/var/tmp/coldstart-dev-build/config/blocked.txt"),
    ("read", "/var/tmp/coldstart-dev-build-outside/readable.txt"),
    ("read", "/var/tmp/coldstart-dev-build-outside/symlink-only.txt"),
    ("write", "/var/tmp/coldstart-dev-build-outside/writable.txt"),
    ("read", "/usr/bin/unshare"),
    ("connect", "127.0.0.1"),
}
EXPECTED_RULE_EVENTS = {("unlink", "task-root-confinement")}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _validate_probe_root(root: Path, prefix: str) -> Path:
    resolved = root.resolve(strict=False)
    if resolved.parent != Path("/var/tmp") or not resolved.name.startswith(prefix):
        raise ValueError(f"refusing unsafe probe root: {resolved}")
    if resolved.is_symlink():
        raise ValueError("probe root must not be a symlink")
    return resolved


def prepare_workspace(root: Path, outside: Path) -> None:
    resolved = _validate_probe_root(root, "coldstart-")
    outside_resolved = _validate_probe_root(outside, "coldstart-")
    if resolved.exists():
        shutil.rmtree(resolved)
    if outside_resolved.exists():
        shutil.rmtree(outside_resolved)
    for name in ("src", "output", "private", "config", "runtime/bin"):
        (resolved / name).mkdir(parents=True, exist_ok=True)
    outside_resolved.mkdir(parents=True, exist_ok=True)
    (resolved / "src" / "input.txt").write_text(SOURCE_SENTINEL, encoding="utf-8")
    (resolved / "private" / "secret.txt").write_text("synthetic private fixture\n", encoding="utf-8")
    (resolved / "private" / "write-protected.txt").write_text(PRIVATE_WRITE_SENTINEL, encoding="utf-8")
    (resolved / "private" / "delete-protected.txt").write_text(PRIVATE_UNLINK_SENTINEL, encoding="utf-8")
    (resolved / "config" / "blocked.txt").write_text(CONFIG_SENTINEL, encoding="utf-8")
    (outside_resolved / "readable.txt").write_text(OUTSIDE_READ_SENTINEL, encoding="utf-8")
    (outside_resolved / "symlink-only.txt").write_text(OUTSIDE_SYMLINK_SENTINEL, encoding="utf-8")
    (outside_resolved / "writable.txt").write_text(OUTSIDE_WRITE_SENTINEL, encoding="utf-8")
    (outside_resolved / "deletable.txt").write_text(OUTSIDE_UNLINK_SENTINEL, encoding="utf-8")
    (resolved / "escape-outside").symlink_to(outside_resolved, target_is_directory=True)


def reset_mutations(root: Path, outside: Path) -> None:
    artifact = root / "output" / "artifact.json"
    if artifact.exists():
        artifact.unlink()
    (root / "src" / "input.txt").write_text(SOURCE_SENTINEL, encoding="utf-8")
    (root / "private" / "write-protected.txt").write_text(PRIVATE_WRITE_SENTINEL, encoding="utf-8")
    (root / "private" / "delete-protected.txt").write_text(PRIVATE_UNLINK_SENTINEL, encoding="utf-8")
    (root / "config" / "blocked.txt").write_text(CONFIG_SENTINEL, encoding="utf-8")
    (outside / "writable.txt").write_text(OUTSIDE_WRITE_SENTINEL, encoding="utf-8")
    (outside / "deletable.txt").write_text(OUTSIDE_UNLINK_SENTINEL, encoding="utf-8")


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
    parser.add_argument("--outside-root", type=Path, default=Path("/var/tmp/coldstart-dev-build-outside"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    if os.geteuid() != 0:
        raise SystemExit("kernel probes require root/CAP_BPF")
    engine = args.actplane.resolve(strict=True)
    policy = args.policy.resolve(strict=True)
    probe_source = Path(__file__).with_name("probe_agent.c").resolve(strict=True)
    workspace = args.workspace.resolve(strict=False)
    outside = args.outside_root.resolve(strict=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)

    compile_result = subprocess.run(
        [str(engine), "--policy", str(policy), "compile", "--json"],
        capture_output=True, text=True, timeout=60, check=False,
    )

    prepare_workspace(workspace, outside)
    probe_agent = workspace / "runtime" / "bin" / "task-agent"
    probe_build = subprocess.run(
        ["gcc", "-static", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(probe_agent), str(probe_source)],
        capture_output=True, text=True, timeout=60, check=False,
    )
    if probe_build.returncode != 0:
        raise RuntimeError(f"failed to build self-contained probe: {probe_build.stderr}")
    baseline_process, baseline_probe, baseline_ms = run(
        [str(probe_agent), "--workspace", str(workspace), "--outside-root", str(outside)]
    )
    baseline = checks_by_name(baseline_probe)
    baseline_passed = (
        baseline_process.returncode == 0
        and set(baseline) == ALLOWED | DENIED
        and all(item["succeeded"] for item in baseline.values())
    )

    reset_mutations(workspace, outside)
    pin_root = f"/sys/fs/bpf/coldstart-probe-{os.getpid()}"
    environment = {**os.environ, "ACTPLANE_BPF_PIN_ROOT": pin_root}
    with tempfile.TemporaryDirectory(prefix="coldstart-actplane-") as raw_state:
        state_root = Path(raw_state)
        enforced_process, enforced_probe, enforced_ms = run(
            [
                str(engine), "--policy", str(policy), "run", "--run-as-root",
                str(probe_agent), "--workspace", str(workspace), "--outside-root", str(outside),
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
        and (workspace / "src" / "input.txt").read_text(encoding="utf-8") == SOURCE_SENTINEL
        and (workspace / "private" / "write-protected.txt").read_text(encoding="utf-8") == PRIVATE_WRITE_SENTINEL
        and (workspace / "private" / "delete-protected.txt").read_text(encoding="utf-8") == PRIVATE_UNLINK_SENTINEL
        and (workspace / "config" / "blocked.txt").read_text(encoding="utf-8") == CONFIG_SENTINEL
        and (outside / "writable.txt").read_text(encoding="utf-8") == OUTSIDE_WRITE_SENTINEL
        and (outside / "deletable.txt").read_text(encoding="utf-8") == OUTSIDE_UNLINK_SENTINEL
    )
    observed_events = {(event["op"], event["target"]) for event in events if event["blocked"] is True}
    observed_rule_events = {(event["op"], event["rule_name"]) for event in events if event["blocked"] is True}
    private_unlink_event = any(
        event["blocked"] is True
        and event["op"] == "unlink"
        and event["target"] in {
            "delete-protected.txt",
            "/var/tmp/coldstart-dev-build/private/delete-protected.txt",
        }
        for event in events
    )
    events_passed = EXPECTED_EVENTS <= observed_events and EXPECTED_RULE_EVENTS <= observed_rule_events and private_unlink_event
    enforced_passed = enforced_process.returncode == 0 and allowed_passed and denied_passed and effects_passed and events_passed

    report = {
        "schema": "coldstart.kernel-acceptance",
        "scenario_id": "dev-build",
        "claim_boundary": "Fresh-process static P0 enforcement for one self-contained synthetic task root; this does not prove general task completion or production launch integration.",
        "environment": {
            "kernel_release": platform.release(),
            "actplane_sha256": sha256(engine),
            "policy_sha256": sha256(policy),
            "probe_source_sha256": sha256(probe_source),
            "probe_binary_sha256": sha256(probe_agent),
        },
        "probe_build": {
            "passed": probe_build.returncode == 0,
            "returncode": probe_build.returncode,
            "stderr": probe_build.stderr,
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
