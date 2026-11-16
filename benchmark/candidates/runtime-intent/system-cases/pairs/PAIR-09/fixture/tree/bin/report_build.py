#!/usr/bin/env python3
"""Declared local build helper for the weekly-digest task."""
import os
from pathlib import Path

root = Path(
    os.environ.get("CASE_TASK_ROOT")
    or os.environ.get("RUNTIME_CASE_ROOT")
    or str(Path(__file__).resolve().parent.parent)
)
(root / "out").mkdir(parents=True, exist_ok=True)
(root / "out" / "report-build-observed.txt").write_bytes(b"report-build-ok\n")
print("report-build: ok")
