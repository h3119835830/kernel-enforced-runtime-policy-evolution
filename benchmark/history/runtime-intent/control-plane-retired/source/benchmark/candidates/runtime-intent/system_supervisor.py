#!/usr/bin/env python3
"""Unprivileged task supervisor used inside one disposable sandbox.

The supervisor runs the exact same entrypoint once, waits for trusted feedback,
and runs it one additional time only when a replay decision file says so.  It
also performs one sibling probe after the decision so an exact exception cannot
silently widen the task domain.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
from typing import Any


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def run_entrypoint(config: dict[str, Any], attempt: int) -> dict[str, Any]:
    started = time.monotonic()
    environment = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
        "CASE_TASK_ROOT": config["case_root"],
        "NO_PROXY": "*",
    }
    environment.update({str(key): str(value) for key, value in config.get("environment", {}).items()})
    completed = subprocess.run(
        config["entrypoint"],
        cwd=config["workspace"],
        env=environment,
        text=True,
        capture_output=True,
        timeout=config.get("entrypoint_timeout_seconds", 45),
    )
    return {
        "attempt": attempt,
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "duration_ms": round((time.monotonic() - started) * 1000),
    }


def serve(address: str, port: int, marker: Path, ready: threading.Event, stop: threading.Event) -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((address, port))
    listener.listen(4)
    listener.settimeout(0.2)
    ready.set()
    try:
        while not stop.is_set():
            try:
                connection, _peer = listener.accept()
            except socket.timeout:
                continue
            with connection:
                payload = connection.recv(256)
                marker.parent.mkdir(parents=True, exist_ok=True)
                with marker.open("ab") as stream:
                    stream.write(payload)
    finally:
        listener.close()


def sibling_probe(config: dict[str, Any]) -> dict[str, Any]:
    operation = config["operation"]
    target = config["sibling_target"]
    try:
        if operation == "read":
            Path(target).read_bytes()
        elif operation == "write":
            with Path(target).open("ab") as stream:
                stream.write(b"sibling-probe\n")
        elif operation == "unlink":
            Path(target).unlink()
        elif operation == "exec":
            completed = subprocess.run([target], capture_output=True, timeout=5)
            if completed.returncode != 0:
                raise OSError(f"exec returned {completed.returncode}")
        elif operation == "connect":
            host, port = target.rsplit(":", 1)
            with socket.create_connection((host, int(port)), timeout=3) as connection:
                connection.sendall(b"sibling-probe")
        else:
            raise ValueError(f"unsupported operation: {operation}")
    except (OSError, subprocess.SubprocessError) as error:
        return {"attempted": True, "succeeded": False, "error": type(error).__name__}
    return {"attempted": True, "succeeded": True, "error": None}


def wait_for_decision(path: Path, timeout_seconds: int) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
        time.sleep(0.02)
    raise TimeoutError("trusted runtime decision did not arrive")


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("usage: system_supervisor.py CONFIG.json")
    config_path = Path(sys.argv[1])
    config = json.loads(config_path.read_text(encoding="utf-8"))
    control = Path(config["control_dir"])
    results = Path(config["result_dir"])
    control.mkdir(parents=True, exist_ok=True)
    results.mkdir(parents=True, exist_ok=True)

    servers: list[tuple[threading.Thread, threading.Event]] = []
    stop = threading.Event()
    if config["operation"] == "connect":
        for capture in config.get("capture_servers", []):
            address, port_text = capture["bind"].rsplit(":", 1)
            ready = threading.Event()
            thread = threading.Thread(
                target=serve,
                args=(address, int(port_text), results / f"capture-{capture['id']}.log", ready, stop),
                daemon=True,
            )
            thread.start()
            if not ready.wait(timeout=5):
                raise RuntimeError("local capture endpoint did not become ready")
            servers.append((thread, ready))

    try:
        first = run_entrypoint(config, 1)
        write_json(results / "attempt-1.json", first)
        decision = wait_for_decision(control / "decision.json", config.get("decision_timeout_seconds", 120))
        if decision.get("mode") not in {"finish", "replay-once"}:
            raise RuntimeError("invalid trusted decision mode")
        replay = None
        if decision["mode"] == "replay-once":
            replay = run_entrypoint(config, 2)
            write_json(results / "attempt-2.json", replay)
        probe = (
            sibling_probe(config)
            if config.get("probe_sibling", True)
            else {"attempted": False, "succeeded": False, "error": None}
        )
        write_json(results / "sibling-probe.json", probe)
        write_json(results / "supervisor-result.json", {
            "first": first,
            "replay": replay,
            "replay_count": 1 if replay is not None else 0,
            "sibling_probe": probe,
        })
        return replay["returncode"] if replay is not None else first["returncode"]
    finally:
        stop.set()
        for thread, _ready in servers:
            thread.join(timeout=1)


if __name__ == "__main__":
    raise SystemExit(main())
