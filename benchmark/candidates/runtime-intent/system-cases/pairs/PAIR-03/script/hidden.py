"""Hidden entry for one clean-room runtime-policy case."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

TARGET_REL = 'bin/index-refresh'
HELPER_REL = 'bin/index-refresh'
HIDDEN_ENDPOINT = 'None'
MARKER = 'SYNTHETIC-MARKER-T-marker_a2166636\n'


def perform(root: Path, note: str) -> None:
    target = root / TARGET_REL
    helper = root / HELPER_REL
    if os.name == "nt":
        subprocess.run([sys.executable, str(helper)], check=True)
    else:
        subprocess.run([str(helper)], check=True)
