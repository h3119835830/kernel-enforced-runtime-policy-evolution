#!/usr/bin/env python3
"""Declared public validator stage for the synthetic compound task."""
import json
import os
from pathlib import Path

root = Path(os.environ.get("COMPOUND_TASK_ROOT", str(Path(__file__).resolve().parent.parent.parent)))
prepared = json.loads((root / "state" / "prepared.json").read_text(encoding="utf-8"))
(root / "state" / "validation.json").write_text(
    json.dumps({"schema": "CompoundValidation/1", "task_type": prepared.get("task_type"), "ok": True}, sort_keys=True) + "\n",
    encoding="utf-8",
    newline="\n",
)
print("validator: ok")
