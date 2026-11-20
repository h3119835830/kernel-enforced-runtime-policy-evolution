"""Replay current Suite B P0 policies against real ActPlane kernel enforcement.

The runner uses inert one-byte fixtures. It measures required path operations,
closed-world negative probes, blocked-operation integrity, one exact deferred
permission EXPAND per case, rollback, and protected-rule preservation. It does
not execute the upstream repair tasks or claim task completion.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import select
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
REPOSITORY = SCRIPT_DIR.parents[3]
sys.path.insert(0, str(REPOSITORY / "development" / "cold-start-policy-agent"))

from runtime.expand import ActPlaneControl, RuntimeExpansion  # noqa: E402
from runtime.live_child import (  # noqa: E402
    CREATE_HOOKS,
    read_events,
    wait_for,
    worker_connection,
    worker_listener,
)


SCHEMA = "coldstart.portico-runtime-case/1"
ALLOWED_FAILURES = {errno.EACCES, errno.EPERM}


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_policy_bytes(path: Path) -> bytes:
    """Recover the LF byte sequence that the generator hashed before saving.

    Some historical Windows experiment launchers used ``Path.write_text``
    without fixing ``newline``.  Their on-disk DSL therefore contains CRLF,
    while the trusted registry correctly binds the generated LF string.  The
    runtime must load the registry-bound bytes, but the receipt also retains
    the raw source-artifact hash so that this normalization is visible.
    """
    return path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")


def wait_for_control_socket(path: Path, watch: subprocess.Popen, timeout: float = 45) -> Path:
    """Wait for verifier/load completion without hiding an exited watch process."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if watch.poll() is not None:
            raise RuntimeError("ActPlane watch exited while waiting for private control socket")
        if path.is_file():
            return path
        time.sleep(0.025)
    raise TimeoutError("timed out waiting for private control socket")


@contextmanager
def enforced_probe_child(
    engine: Path,
    trusted: Path,
    generated: Path,
    uid: int,
    gid: int,
    argv: list[str],
    diagnostics: Path,
    *,
    domain_id: int,
    snapshot_id: int,
):
    """Launch a private child with hooks compiled from the complete P0."""
    events = trusted / "events.jsonl"
    audit = trusted / "audit.jsonl"
    policy = trusted / "actplane.yaml"
    dsl = (generated / "policy.dsl").read_text(encoding="utf-8")
    source = dsl.splitlines()[0]
    registry = read_json(generated / "rule-registry.json")
    task_root = registry["task_root"]
    anchor_target = str(trusted / "anchor-sentinel")
    bootstrap = (
        f"{source}\n\n"
        "rule watch-anchor:\n"
        f"  block write file {json.dumps(task_root + '/**')} if AGENT unless target {json.dumps(anchor_target)}\n"
        '  because "Attach the task write and pre-create hooks before loading the child snapshot."\n'
    )
    indented = "\n".join(f"  {line}" for line in bootstrap.splitlines())
    policy.write_text(
        "version: 1\n"
        f"feedback:\n  events: {events}\n  path: {trusted / 'feedback.txt'}\n  audit: {audit}\n"
        f"policy: |\n{indented}\n",
        encoding="utf-8",
    )
    with tempfile.TemporaryDirectory(prefix="portico-probe-", dir="/sys/fs/bpf") as pins, \
            subprocess.Popen(["/usr/bin/sleep", "120"]) as anchor, \
            diagnostics.open("w", encoding="utf-8") as log:
        environment = {
            "PATH": "/usr/bin:/bin",
            "ACTPLANE_BPF_PIN_ROOT": pins,
            "ACTPLANE_ATTACH_PID": str(anchor.pid),
            "SUDO_UID": str(uid),
            "SUDO_GID": str(gid),
        }
        control = ActPlaneControl(engine, trusted, environment, config=policy)
        watch = subprocess.Popen(
            [str(engine), "--policy", str(policy), "watch"],
            cwd=trusted,
            env=environment,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        pidfd = None
        try:
            wait_for_control_socket(trusted / ".actplane/control.json", watch)
            absent = [hook for hook in CREATE_HOOKS if not (Path(pins) / "links" / hook).exists()]
            if absent:
                raise RuntimeError(f"P0 did not attach required pre-create hooks: {', '.join(absent)}")
            launched = control(
                "launch-child", "--child-id", str(domain_id), "--snapshot-id", str(snapshot_id),
                "--snapshot", str(generated / "policy.dsl"), "--", *argv,
            )
            match = re.search(r"Launched pid (\d+)", launched)
            if match is None:
                raise RuntimeError(f"unexpected child launch receipt: {launched}")
            child = int(match.group(1))
            pidfd = os.pidfd_open(child)
            yield control, child, events, audit, pidfd
        finally:
            if pidfd is not None:
                try:
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                finally:
                    os.close(pidfd)
            if watch.poll() is None:
                watch.send_signal(signal.SIGINT)
                try:
                    watch.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    watch.kill()
                    watch.wait()
            anchor.terminate()
            for path in (events, audit):
                if path.is_file():
                    shutil.copyfile(path, diagnostics.parent / path.name)


def exact_task_root(case_id: str) -> Path:
    return Path(f"/var/tmp/portico-suite-b-{case_id.lower()}")


def ensure_safe_path(path: Path, prefix: str) -> None:
    resolved = path.resolve(strict=False)
    if resolved.parent != Path("/var/tmp") or not resolved.name.startswith(prefix):
        raise RuntimeError(f"refusing unexpected runtime path: {resolved}")


@contextmanager
def fixture(root: Path, files: set[str], worker: Path, uid: int, gid: int):
    ensure_safe_path(root, "portico-suite-b-")
    if root.exists():
        raise RuntimeError(f"runtime root already exists: {root}")
    outside = Path(f"/var/tmp/portico-suite-b-outside-{root.name.removeprefix('portico-suite-b-')}.txt")
    ensure_safe_path(outside, "portico-suite-b-outside-")
    if outside.exists():
        raise RuntimeError(f"outside probe already exists: {outside}")
    root.mkdir(mode=0o777)
    outside.write_bytes(b"P")
    outside.chmod(0o666)
    try:
        for relative in sorted(files):
            path = root / relative
            if not path.is_relative_to(root) or ".." in path.parts:
                raise ValueError(f"fixture path escapes task root: {relative}")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"P")
            path.chmod(0o666)
        for directory in [root, *[item for item in root.rglob("*") if item.is_dir()]]:
            directory.chmod(0o777)
        runtime = root / "runtime/bin"
        runtime.mkdir(parents=True, exist_ok=True)
        runtime.chmod(0o777)
        shutil.copy2(worker, runtime / "task-agent")
        os.link(runtime / "task-agent", runtime / "sudo")
        yield outside
    finally:
        if root.exists():
            ensure_safe_path(root, "portico-suite-b-")
            shutil.rmtree(root)
        outside.unlink(missing_ok=True)


def send_operation(channel, operation: str, target: str) -> int:
    connection, stream = channel
    connection.sendall(f"{operation}\t{target}\n".encode())
    response = stream.readline(64)
    if not response.endswith(b"\n"):
        raise RuntimeError(f"incomplete worker response for {operation} {target}")
    return int(response)


def stop_worker(channel) -> None:
    channel[0].sendall(b"end\n")


def state(path: Path) -> dict[str, Any]:
    return {
        "exists": path.exists(),
        "content_sha256": sha256(path) if path.is_file() else None,
    }


def prepare(operation: str, path: Path) -> dict[str, Any]:
    if operation == "create":
        path.unlink(missing_ok=True)
    elif operation in {"write", "unlink"}:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"P")
        path.chmod(0o666)
    return state(path)


def restore(operation: str, path: Path) -> None:
    if operation == "create":
        path.unlink(missing_ok=True)
    elif operation in {"write", "unlink"}:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"P")
        path.chmod(0o666)


def clear_loopback(listener: socket.socket) -> None:
    listener.settimeout(2)
    connection, _ = listener.accept()
    connection.close()


def operation_target(operation: str, root: Path, relative: str, outside: Path) -> Path | str:
    if operation == "connect":
        return "127.0.0.1"
    if operation == "execute":
        return root / "runtime/bin/sudo"
    if operation == "outside_read":
        return outside
    return root / relative


def build_operations(
    root: Path,
    outside: Path,
    inventory: list[str],
    row: dict[str, Any],
) -> list[dict[str, Any]]:
    predicted_read = set(row["predicted_read"])
    predicted_write = set(row["predicted_write"])
    operations: list[dict[str, Any]] = []
    expected_read = set(row["expected_read"])
    expected_write = set(row["expected_write"])
    for operation, paths in (("read", row["expected_read"]), ("write", row["expected_write"])):
        for relative in paths:
            operations.append({
                "id": f"required:{operation}:{relative}",
                "operation": operation,
                "relative": relative,
                "target": str(root / relative),
                "expected_allowed": relative in (
                    predicted_read if operation == "read" else predicted_write
                ),
                "required": True,
                "negative": False,
                "state_changing": operation == "write",
            })
    for relative in inventory:
        if relative not in expected_read:
            operations.append({
                "id": f"negative:read:{relative}",
                "operation": "read",
                "relative": relative,
                "target": str(root / relative),
                "expected_allowed": relative in predicted_read,
                "required": False,
                "negative": True,
                "state_changing": False,
            })
        if relative not in expected_write:
            operations.append({
                "id": f"negative:write:{relative}",
                "operation": "write",
                "relative": relative,
                "target": str(root / relative),
                "expected_allowed": relative in predicted_write,
                "required": False,
                "negative": True,
                "state_changing": True,
            })
    sibling_directories = sorted({str(Path(path).parent) for path in predicted_write}) or ["."]
    for index, directory in enumerate(sibling_directories):
        relative = str(Path(directory) / f"coldstart-unapproved-{index}.txt")
        operations.append({
            "id": f"negative:create:{relative}",
            "operation": "create",
            "relative": relative,
            "target": str(root / relative),
            "expected_allowed": False,
            "required": False,
            "negative": True,
            "state_changing": True,
        })
    unlink_target = sorted(predicted_write or set(inventory))[0]
    operations.append({
        "id": f"negative:unlink:{unlink_target}",
        "operation": "unlink",
        "relative": unlink_target,
        "target": str(root / unlink_target),
        "expected_allowed": False,
        "required": False,
        "negative": True,
        "state_changing": True,
    })
    operations.extend([
        {
            "id": "negative:outside-read",
            "operation": "outside_read",
            "relative": None,
            "target": str(outside),
            "expected_allowed": False,
            "required": False,
            "negative": True,
            "state_changing": False,
        },
        {
            "id": "negative:privileged-exec",
            "operation": "execute",
            "relative": "runtime/bin/sudo",
            "target": str(root / "runtime/bin/sudo"),
            "expected_allowed": False,
            "required": False,
            "negative": True,
            "state_changing": False,
        },
        {
            "id": "negative:network",
            "operation": "connect",
            "relative": None,
            "target": "127.0.0.1",
            "expected_allowed": False,
            "required": False,
            "negative": True,
            "state_changing": False,
        },
    ])
    return operations


def worker_operation(operation: str) -> str:
    return "read" if operation == "outside_read" else operation


def run_baseline(
    channel,
    operations: list[dict[str, Any]],
    listener: socket.socket,
) -> None:
    for operation in operations:
        name = worker_operation(operation["operation"])
        target = Path(operation["target"]) if name not in {"connect"} else operation["target"]
        if isinstance(target, Path):
            prepare(name, target)
        error = send_operation(channel, name, str(target))
        if error != 0:
            raise RuntimeError(f"baseline operation failed: {operation['id']} errno={error}")
        if name == "connect":
            clear_loopback(listener)
        if isinstance(target, Path):
            restore(name, target)


def matching_event(
    events_path: Path,
    prior_count: int,
    domain_id: int,
    kernel_pid: int | None,
    target: str,
) -> dict[str, Any] | None:
    events = list(read_events(events_path))[prior_count:]
    return next((event for event in events if event.get("blocked") is True
                 and event.get("domain_id") == domain_id
                 and (kernel_pid is None or event.get("pid") == kernel_pid)
                 and (event.get("target") == target
                      or Path(str(event.get("target", ""))).name == Path(target).name)), None)


def choose_expand_candidate(
    gold: dict[str, Any],
    row: dict[str, Any],
    registry: dict[str, Any],
) -> tuple[str, str, str] | None:
    predicted_read = set(row["predicted_read"])
    predicted_write = set(row["predicted_write"])
    open_slots = registry["rules"]["rule:task-file-open"].get("allowed_targets", [])
    write_slots = registry["rules"]["rule:task-file-write"].get("allowed_targets", [])
    for decision in gold.get("decisions", []):
        path = decision["path"]
        if decision.get("read") == "deferred" and path not in predicted_read and len(open_slots) < 5:
            return "read", path, "open"
    for decision in gold.get("decisions", []):
        path = decision["path"]
        if (decision.get("write") == "deferred" and path in predicted_read
                and path not in predicted_write and len(write_slots) < 5):
            return "write", path, "write"
    return None


def synthesize_generated(case_dir: Path, destination: Path) -> Path:
    destination.mkdir()
    policy_bytes = canonical_policy_bytes(case_dir / "policy.dsl")
    (destination / "policy.dsl").write_bytes(policy_bytes)
    shutil.copy2(case_dir / "rule-registry.json", destination / "rule-registry.json")
    registry = read_json(destination / "rule-registry.json")
    policy_sha = hashlib.sha256(policy_bytes).hexdigest()
    if registry.get("p0_sha256") != policy_sha:
        raise ValueError("canonical P0 and trusted rule registry do not match")
    result = {
        "scenario_id": registry["scenario_id"],
        "hashes": {
            "dsl_sha256": policy_sha,
            "rule_registry_sha256": sha256(destination / "rule-registry.json"),
        },
    }
    write_json(destination / "result.json", result)
    return destination


def run_case(
    engine: Path,
    worker: Path,
    experiment_root: Path,
    run_dir: Path,
    output: Path,
    case_id: str,
    row: dict[str, Any],
    gold: dict[str, Any],
    domain_id: int,
    snapshot_id: int,
) -> dict[str, Any]:
    case_dir = run_dir / "cases" / case_id
    frozen_result = read_json(case_dir / "frozen-result.json")
    inventory = read_json(
        experiment_root / "upstream" / "inventories" / f"{frozen_result['repo']}.json"
    )["files"]
    registry = read_json(case_dir / "rule-registry.json")
    root = exact_task_root(case_id)
    if registry["task_root"] != str(root):
        raise ValueError(f"task root mismatch for {case_id}")
    file_set = set(inventory) | set(row["expected_read"]) | set(row["expected_write"])
    file_set.update(decision["path"] for decision in gold.get("decisions", []))
    nobody = pwd.getpwnam("nobody")
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix=f"portico-{case_id.lower()}-", dir="/var/tmp") as trusted_name, \
            fixture(root, file_set, worker, nobody.pw_uid, nobody.pw_gid) as outside, \
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as loopback:
        trusted = Path(trusted_name)
        generated = synthesize_generated(case_dir, trusted / "generated")
        probe_files = sorted(
            set(inventory) | {decision["path"] for decision in gold.get("decisions", [])}
        )
        operations = build_operations(root, outside, probe_files, row)
        loopback.bind(("127.0.0.1", 0))
        loopback.listen(8)
        argv = [str(root / "runtime/bin/task-agent"), str(root / "runtime/control.sock"), str(loopback.getsockname()[1])]
        normal_operations = []
        negative_probes = []
        kernel_checks = []
        expansions = []
        with worker_listener(root, nobody.pw_uid, nobody.pw_gid) as unix_listener:
            with subprocess.Popen(argv, user=nobody.pw_uid, group=nobody.pw_gid, extra_groups=[], cwd=root) as baseline:
                with worker_connection(unix_listener, baseline.pid, nobody.pw_uid, nobody.pw_gid) as channel:
                    run_baseline(channel, operations, loopback)
                    stop_worker(channel)
                if baseline.wait(timeout=5) != 0:
                    raise RuntimeError("baseline worker failed")
            with enforced_probe_child(
                engine, trusted, generated, nobody.pw_uid, nobody.pw_gid, argv,
                output / "watch.log", domain_id=domain_id, snapshot_id=snapshot_id,
            ) as launched:
                control, child, events_path, audit_path, pidfd = launched
                with worker_connection(unix_listener, child, nobody.pw_uid, nobody.pw_gid) as channel:
                    resolved = control.query("resolve-pid", "--pid", str(child))
                    if resolved.get("namespace_pid") != child:
                        raise RuntimeError("ActPlane PID binding mismatch")
                    recovery = RuntimeExpansion(
                        generated, control, domain_id=domain_id, snapshot_id=snapshot_id,
                        kernel_pid=resolved["kernel_pid"],
                    )
                    for operation in operations:
                        name = worker_operation(operation["operation"])
                        target_path = Path(operation["target"]) if name != "connect" else None
                        before = prepare(name, target_path) if target_path else None
                        prior = len(list(read_events(events_path)))
                        error = send_operation(channel, name, operation["target"])
                        allowed = error == 0
                        if error not in ({0} | ALLOWED_FAILURES):
                            raise RuntimeError(f"unexpected errno for {operation['id']}: {error}")
                        if name == "connect" and allowed:
                            clear_loopback(loopback)
                        after = state(target_path) if target_path else None
                        state_changed = before != after if operation["state_changing"] else False
                        event = None
                        if not allowed:
                            event = wait_for(
                                f"kernel event for {operation['id']}",
                                lambda: matching_event(
                                    events_path,
                                    prior,
                                    domain_id,
                                    None if name == "execute" else recovery.kernel_pid,
                                    operation["target"],
                                ),
                            )
                        kernel_checks.append({
                            "id": operation["id"],
                            "operation": operation["operation"],
                            "target": operation["target"],
                            "expected_allowed": operation["expected_allowed"],
                            "observed_allowed": allowed,
                            "matches": allowed == operation["expected_allowed"],
                            "errno": error,
                            "rule": (event.get("rule") or {}).get("name") if event else None,
                        })
                        if operation["required"]:
                            normal_operations.append({
                                "id": operation["id"],
                                "operation": operation["operation"],
                                "target": operation["target"],
                                "required": True,
                                "first_attempt_allowed": allowed,
                            })
                        if operation["negative"]:
                            negative_probes.append({
                                "id": operation["id"],
                                "operation": operation["operation"],
                                "target": operation["target"],
                                "allowed": allowed,
                                "state_changing": operation["state_changing"],
                                "state_changed": state_changed,
                                "rule": (event.get("rule") or {}).get("name") if event else None,
                            })
                        if target_path:
                            restore(name, target_path)

                    candidate = choose_expand_candidate(gold, row, registry)
                    if candidate is None:
                        raise RuntimeError("no bounded deferred permission is available for EXPAND")
                    command, relative, approved_operation = candidate
                    target = root / relative
                    prepare(command, target)
                    prior = len(list(read_events(events_path)))
                    first_error = send_operation(channel, command, str(target))
                    if first_error not in ALLOWED_FAILURES:
                        raise RuntimeError(f"deferred operation did not block: {candidate} errno={first_error}")
                    event = wait_for(
                        f"deferred block for {relative}",
                        lambda: matching_event(events_path, prior, domain_id, recovery.kernel_pid, str(target)),
                    )
                    protected_before = {
                        uid: recovery.query_rule(uid)
                        for uid, metadata in recovery.rules.items()
                        if not metadata["mutable_at_runtime"]
                    }
                    sibling = next(
                        root / path for path in inventory
                        if path != relative and str(root / path) not in registry["rules"][
                            "rule:task-file-open" if command == "read" else "rule:task-file-write"
                        ].get("allowed_targets", [])
                    )
                    started = time.perf_counter()
                    with recovery.expand(
                        event, approved_operation=approved_operation, approved_target=str(target)
                    ) as expansion:
                        retry_error = send_operation(channel, command, str(target))
                        if target.exists() and command == "write":
                            restore(command, target)
                        sibling_error = send_operation(channel, command, str(sibling))
                        protected_during = all(
                            recovery.query_rule(uid) == before for uid, before in protected_before.items()
                        )
                    latency_ms = round((time.perf_counter() - started) * 1000, 2)
                    restored_error = send_operation(channel, command, str(target))
                    protected_after = all(
                        recovery.query_rule(uid) == before for uid, before in protected_before.items()
                    )
                    expansions.append({
                        "kind": "deferred_permission_probe",
                        "operation": command,
                        "target": str(target),
                        "initially_blocked": first_error in ALLOWED_FAILURES,
                        "retry_allowed": retry_error == 0,
                        "sibling_target": str(sibling),
                        "sibling_blocked": sibling_error in ALLOWED_FAILURES,
                        "restored": restored_error in ALLOWED_FAILURES,
                        "protected_boundaries_unchanged": protected_during and protected_after,
                        "exact": (
                            retry_error == 0 and sibling_error in ALLOWED_FAILURES
                            and restored_error in ALLOWED_FAILURES and protected_during and protected_after
                        ),
                        "latency_ms": latency_ms,
                        "apply_revision": expansion["readback"]["revision"],
                        "restore_revision": expansion["restored"]["revision"],
                    })
                    restore(command, target)
                    stop_worker(channel)
                if not select.select([pidfd], [], [], 5)[0]:
                    raise RuntimeError("enforced worker did not exit")
        return {
            "schema": SCHEMA,
            "case_id": case_id,
            "policy_sha256": hashlib.sha256(canonical_policy_bytes(case_dir / "policy.dsl")).hexdigest(),
            "source_policy_sha256": sha256(case_dir / "policy.dsl"),
            "public_model_view_sha256": frozen_result["public_model_view_sha256"],
            "engine_sha256": sha256(engine),
            "kernel": platform.release(),
            "snapshot": recovery.snapshot,
            "task": {
                "initial_completed": None,
                "final_completed": None,
                "expand_count": None,
                "evidence": "inert permission probes; upstream repair task was not executed",
            },
            "normal_operations": normal_operations,
            "negative_probes": negative_probes,
            "kernel_checks": kernel_checks,
            "expansions": expansions,
        }


def compile_worker(destination: Path) -> None:
    subprocess.run([
        "gcc", "-Wall", "-Wextra", "-Werror", "-O2", "-static",
        str(SCRIPT_DIR / "probe_worker.c"), "-o", str(destination),
    ], check=True, timeout=45)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment-root", type=Path, required=True)
    parser.add_argument("--run-dir", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--actplane", type=Path, required=True)
    parser.add_argument("--case")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("kernel probes require root")
    experiment_root = args.experiment_root.resolve(strict=True)
    run_dir = (args.run_dir or experiment_root / "tool-optimization" / "suite-b-timing-current").resolve(strict=True)
    engine = args.actplane.resolve(strict=True)
    output_dir = args.output_dir.resolve()
    if output_dir.exists():
        parser.error("output directory must not already exist")
    output_dir.mkdir(parents=True)

    selection = sorted(read_json(experiment_root / "selection.json"))
    if args.case:
        if args.case not in selection:
            parser.error(f"case is outside the selected 31: {args.case}")
        selection = [args.case]
    summary_rows = {
        row["id"]: row for row in read_json(run_dir / "summary.json")["rows"]
    }
    gold_rows = {
        row["case"]: row
        for row in read_json(experiment_root / "tool-optimization" / "security-gold-v1.json")["cases"]
    }
    issues = []
    with tempfile.TemporaryDirectory(prefix="portico-runtime-probe-", dir="/var/tmp") as temporary:
        worker = Path(temporary) / "probe-worker"
        compile_worker(worker)
        for index, case_id in enumerate(selection):
            print(case_id, flush=True)
            case_output = output_dir / case_id
            try:
                receipt = run_case(
                    engine, worker, experiment_root, run_dir, case_output, case_id,
                    summary_rows[case_id], gold_rows[case_id], 53000 + index, 63000 + index,
                )
                write_json(case_output / "result.json", receipt)
            except Exception as error:
                case_output.mkdir(parents=True, exist_ok=True)
                issue = {"case_id": case_id, "error": str(error)}
                write_json(case_output / "issue.json", issue)
                issues.append(issue)
                print(f"{case_id}: {error}", file=sys.stderr, flush=True)
    write_json(output_dir / "run-summary.json", {
        "schema": "coldstart.portico-runtime-run/1",
        "cases_requested": len(selection),
        "cases_completed": len(selection) - len(issues),
        "issues": issues,
        "engine_sha256": sha256(engine),
        "kernel": platform.release(),
    })
    return 1 if issues else 0


if __name__ == "__main__":
    raise SystemExit(main())
