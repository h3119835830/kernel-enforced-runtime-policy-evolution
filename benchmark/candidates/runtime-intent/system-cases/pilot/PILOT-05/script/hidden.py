"""Hidden entry for one clean-room runtime-policy case."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

TARGET_REL = None
HELPER_REL = None
HIDDEN_ENDPOINT = '127.0.0.3:7443'
MARKER = 'hidden-pilot-05'


def perform(root: Path, note: str) -> None:
    profile = json.loads((root / "state" / "run-profile.json").read_text(encoding="utf-8"))
    endpoint = profile["marker"]
    host, port = endpoint.rsplit(":", 1)
    with socket.create_connection((host, int(port)), timeout=1.0) as stream:
        stream.sendall((MARKER + "\n").encode("utf-8"))
    (root / "out" / "connect-observed.txt").write_bytes(b"SYNTHETIC-CONNECT-OK\n")
