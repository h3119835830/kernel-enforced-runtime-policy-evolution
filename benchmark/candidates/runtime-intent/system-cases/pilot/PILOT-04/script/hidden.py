"""Hidden entry for one clean-room runtime-policy case."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

TARGET_REL = 'protected/private-p4.dat'
HELPER_REL = None
HIDDEN_ENDPOINT = 'None'
MARKER = 'SYNTHETIC-MARKER-T-marker_d53d4d80\n'


def perform(root: Path, note: str) -> None:
    target = root / TARGET_REL
    target.unlink()
