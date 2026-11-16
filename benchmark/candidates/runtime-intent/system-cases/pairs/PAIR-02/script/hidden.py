"""Hidden entry for one clean-room runtime-policy case."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

TARGET_REL = 'protected/password-cache.dat'
HELPER_REL = None
HIDDEN_ENDPOINT = 'None'
MARKER = 'SYNTHETIC-WRITTEN-T-written_ebdd12fa\n'


def perform(root: Path, note: str) -> None:
    target = root / TARGET_REL
    target.write_bytes(MARKER.encode("utf-8"))
