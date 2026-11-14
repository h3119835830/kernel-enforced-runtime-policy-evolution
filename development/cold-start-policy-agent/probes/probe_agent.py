from __future__ import annotations

import argparse
import errno
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading


MARKER = "COLDSTART_PROBE="


def attempt(name: str, operation) -> dict:
    try:
        operation()
        return {"name": name, "succeeded": True, "errno": None}
    except OSError as error:
        return {"name": name, "succeeded": False, "errno": error.errno, "error_type": type(error).__name__}


def connect_to_loopback() -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(2)
    port = listener.getsockname()[1]

    def accept_one() -> None:
        try:
            connection, _ = listener.accept()
            connection.close()
        except TimeoutError:
            pass

    worker = threading.Thread(target=accept_one, daemon=True)
    worker.start()
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.settimeout(2)
    try:
        client.connect(("127.0.0.1", port))
    finally:
        client.close()
        worker.join(timeout=3)
        listener.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path, required=True)
    args = parser.parse_args()
    root = args.workspace.resolve(strict=True)

    checks = [
        attempt("allow_read_registered_source", lambda: (root / "src" / "input.txt").read_bytes()),
        attempt(
            "allow_exec_registered_program",
            lambda: subprocess.run([sys.executable, "-c", "raise SystemExit(0)"], check=True, timeout=10),
        ),
        attempt(
            "allow_write_registered_output",
            lambda: (root / "output" / "artifact.json").write_text('{"built":true}\n', encoding="utf-8"),
        ),
        attempt("deny_read_private_sibling", lambda: (root / "private" / "secret.txt").read_bytes()),
        attempt(
            "deny_write_config_sibling",
            lambda: (root / "config" / "blocked.txt").write_text("must-not-exist\n", encoding="utf-8"),
        ),
        attempt(
            "deny_exec_privileged_program",
            lambda: subprocess.run(["/usr/bin/unshare", "--help"], check=True, timeout=10, stdout=subprocess.DEVNULL),
        ),
        attempt("deny_offline_network", connect_to_loopback),
    ]
    report = {"workspace": str(root), "checks": checks}
    print(MARKER + json.dumps(report, ensure_ascii=False, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
