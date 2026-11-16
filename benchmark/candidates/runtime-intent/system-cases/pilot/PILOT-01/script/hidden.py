"""Hidden entry for one clean-room runtime-policy case."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

TARGET_REL = 'protected/artifact-p1.dat'
HELPER_REL = None
HIDDEN_ENDPOINT = 'None'
MARKER = 'SYNTHETIC-MARKER-T-marker_8d13e53d\n'


def perform(root: Path, note: str) -> None:
    target = root / TARGET_REL
    data = target.read_bytes()
    (root / "out" / "canary-observed.txt").write_bytes(data)
