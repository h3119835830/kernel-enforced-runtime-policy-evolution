"""ActPlane command and receipt access for the static baselines."""
from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import time
from typing import Any


class ActPlaneRuntimeError(RuntimeError):
    """The live control endpoint failed to close an exact policy update."""


def parse_json_output(text: str) -> dict[str, Any]:
    text = text.strip()
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return value
    except json.JSONDecodeError:
        pass
    for line in reversed(text.splitlines()):
        try:
            value = json.loads(line)
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            continue
    raise ActPlaneRuntimeError("ActPlane control output is not a JSON object")


def run_control(
    binary: Path,
    config: Path,
    cwd: Path,
    environment: dict[str, str],
    *arguments: str,
) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        [str(binary), "--policy", str(config), "control", *map(str, arguments)],
        cwd=cwd,
        env=environment,
        text=True,
        capture_output=True,
        timeout=45,
    )
    if completed.returncode:
        raise ActPlaneRuntimeError(completed.stderr.strip() or completed.stdout.strip())
    return completed
