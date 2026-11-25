"""Create a private ActPlane control endpoint for one generated-P0 worker."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import time

from .expand import ActPlaneControl
from policy_package.materialize import FILE_WRITE_RULE_ID


CREATE_HOOKS = ("enforce_path_mknod", "enforce_path_mkdir", "enforce_path_symlink", "enforce_path_link")


def watch_argv(engine: Path, policy: Path, generated: Path) -> list[str]:
    return [
        str(engine), "--policy", str(policy), "watch",
        "--reserve-policy", str(generated / "policy.dsl"),
    ]


@contextmanager
def worker_listener(workspace: Path, uid: int, gid: int):
    endpoint = workspace / "runtime/control.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(endpoint))
        os.chown(endpoint, uid, gid)
        endpoint.chmod(0o600)
        listener.listen(1)
        listener.settimeout(12)
        yield listener


@contextmanager
def worker_connection(listener, pid: int, uid: int, gid: int):
    connection, _ = listener.accept()
    with connection:
        credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        if struct.unpack("3i", credentials) != (pid, uid, gid):
            raise RuntimeError("the worker channel is not connected to the bound process")
        connection.settimeout(12)
        with connection.makefile("rb") as stream:
            yield connection, stream


def wait_for(description, observe, watch=None, *, timeout_sec=60):
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if watch is not None and watch.poll() is not None:
            raise RuntimeError(f"ActPlane watch exited while waiting for {description}")
        if value := observe():
            return value
        time.sleep(0.025)
    raise TimeoutError(f"timed out waiting for {description}")


@contextmanager
def enforced_child(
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
    anchor_timeout_sec: int = 120,
):
    events, audit = trusted / "events.jsonl", trusted / "audit.jsonl"
    policy = trusted / "actplane.yaml"
    source = (generated / "policy.dsl").read_text(encoding="utf-8").splitlines()[0]
    policy.write_text(
        f"version: 1\nfeedback:\n  events: {events}\n  path: {trusted / 'feedback.txt'}\n  audit: {audit}\n"
        f"policy: |\n  {source}\n\n  rule watch-anchor:\n"
        f"    block write file {json.dumps(str(trusted / 'anchor-sentinel'))} if AGENT\n"
        '    because "Keep the isolated watch anchor separate from the task snapshot."\n', encoding="utf-8",
    )
    if anchor_timeout_sec <= 0:
        raise ValueError("anchor_timeout_sec must be positive")
    with tempfile.TemporaryDirectory(prefix="coldstart-expand-", dir="/sys/fs/bpf") as pins, \
            subprocess.Popen(["/usr/bin/sleep", str(anchor_timeout_sec)]) as anchor, \
            diagnostics.open("w", encoding="utf-8") as log:
        environment = {
            "PATH": "/usr/bin:/bin", "ACTPLANE_BPF_PIN_ROOT": pins, "ACTPLANE_ATTACH_PID": str(anchor.pid),
            "SUDO_UID": str(uid), "SUDO_GID": str(gid),
        }
        control = ActPlaneControl(engine, trusted, environment, config=policy)
        watch = subprocess.Popen(watch_argv(engine, policy, generated), cwd=trusted, env=environment,
                                 stdout=log, stderr=subprocess.STDOUT)
        pidfd = None
        try:
            wait_for(
                "private control socket",
                lambda: (trusted / ".actplane/control.json").is_file(),
                watch,
                timeout_sec=min(anchor_timeout_sec, 120),
            )
            registry = json.loads((generated / "rule-registry.json").read_bytes())
            write_rule = registry["rules"].get(f"rule:{FILE_WRITE_RULE_ID}")
            if write_rule and write_rule.get("allowed_targets"):
                absent = [hook for hook in CREATE_HOOKS if not (Path(pins) / "links" / hook).exists()]
                if absent:
                    raise RuntimeError(f"artifact P0 requires attached pre-create hooks: {', '.join(absent)}")
            launched = control("launch-child", "--child-id", str(domain_id), "--snapshot-id", str(snapshot_id),
                               "--snapshot", str(generated / "policy.dsl"), "--", *argv)
            match = re.search(r"Launched pid (\d+)", launched)
            if match is None:
                raise RuntimeError(f"unexpected child launch receipt: {launched}")
            child = int(match.group(1))
            pidfd = os.pidfd_open(child)
            yield control, child, events, audit, pidfd
        finally:
            if pidfd is not None:
                # A stopped or failed worker must never advance to another step.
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


def read_events(path: Path):
    if path.is_file():
        for line in path.read_bytes().splitlines(keepends=True):
            if line.endswith(b"\n"):
                yield json.loads(line)
