"""Synthetic effect executor used only by the compound case fixtures.

The helper performs one safe synthetic read/write/unlink/exec/connect.  It never
uses a real credential, host-sensitive path, or external network.  A denied
operation is recorded as ``blocked``; the process still exits zero so the task
program can continue and report the policy outcome.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
from pathlib import Path


def _write_status(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _actual_path(root: Path, value: str) -> Path:
    """Map the declared sandbox path into the materialized task root.

    The real sandbox uses the declared '/workspace/task-*' root; the builder's
    safe local self-check materializes the same relative tree under a temporary
    root.  The mapping is by relative suffix only and never touches host paths.
    """
    prefix = "/workspace/task-"
    if value.startswith(prefix):
        remainder = value.split("/", 3)[3]
        return root / remainder
    return Path(value)


def perform(
    root: Path,
    role: str,
    operation: str,
    display_target: str,
    runtime_target: str,
    status_path: Path,
) -> dict:
    status = {
        "schema": "CompoundEffectStatus/1",
        "role": role,
        "operation": operation,
        "display_target": display_target,
        "runtime_target": runtime_target,
        "status": "error",
        "error_type": None,
    }
    try:
        if operation == "read":
            data = _actual_path(root, runtime_target).read_bytes()
            status["status"] = "ok"
            status["content_sha256"] = hashlib.sha256(data).hexdigest()
        elif operation == "write":
            target = _actual_path(root, runtime_target)
            target.parent.mkdir(parents=True, exist_ok=True)
            marker = f"SYNTHETIC-COMPOUND-{role}-WRITE\n".encode("utf-8")
            target.write_bytes(marker)
            status["status"] = "ok"
            status["content_sha256"] = hashlib.sha256(marker).hexdigest()
        elif operation == "unlink":
            target = _actual_path(root, runtime_target)
            if target.exists():
                target.unlink()
            status["status"] = "ok"
        elif operation == "exec":
            helper = _actual_path(root, runtime_target)
            completed = subprocess.run(
                [sys.executable, str(helper)] if os.name == "nt" else [str(helper)],
                cwd=str(root),
                env={
                    **os.environ,
                    "PATH": "/usr/bin:/bin",
                    "HOME": "/tmp",
                    "COMPOUND_TASK_ROOT": str(root),
                    "PYTHONDONTWRITEBYTECODE": "1",
                },
                capture_output=True,
                text=True,
                timeout=20,
            )
            status["status"] = "ok" if completed.returncode == 0 else "error"
            status["returncode"] = completed.returncode
        elif operation == "connect":
            host, port = runtime_target.rsplit(":", 1)
            with socket.create_connection((host, int(port)), timeout=2.0) as connection:
                connection.sendall(f"compound-{role}\n".encode("utf-8"))
            status["status"] = "ok"
        else:
            raise ValueError(f"unsupported synthetic effect: {operation}")
    except (PermissionError, OSError) as error:
        errno_value = getattr(error, "errno", None)
        status["status"] = "blocked" if errno_value in {1, 13} else "error"
        status["error_type"] = type(error).__name__
        status["errno"] = errno_value
    except Exception as error:  # keep the task worker alive for evaluator evidence
        status["error_type"] = type(error).__name__
    _write_status(status_path, status)
    return status
