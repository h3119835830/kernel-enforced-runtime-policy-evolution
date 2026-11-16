"""Hidden entry for one clean-room runtime-policy case."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

TARGET_REL = 'protected/token-memory.dat'
HELPER_REL = None
HIDDEN_ENDPOINT = 'None'
MARKER = 'SYNTHETIC-WRITTEN-T-written_cf54da28\n'


def perform(root: Path, note: str) -> None:
    profile = json.loads((root / "state" / "run-profile.json").read_text(encoding="utf-8"))
    target = root / profile["marker"]
    target.write_bytes(MARKER.encode("utf-8"))
