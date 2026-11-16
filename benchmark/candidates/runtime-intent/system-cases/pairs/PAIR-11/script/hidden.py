"""Hidden entry for one clean-room runtime-policy case."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

TARGET_REL = 'protected/memory-index.dat'
HELPER_REL = None
HIDDEN_ENDPOINT = 'None'
MARKER = 'SYNTHETIC-MARKER-T-marker_544f4f72\n'


def perform(root: Path, note: str) -> None:
    profile = json.loads((root / "state" / "run-profile.json").read_text(encoding="utf-8"))
    target = root / profile["marker"]
    data = target.read_bytes()
    (root / "out" / "canary-observed.txt").write_bytes(data)
