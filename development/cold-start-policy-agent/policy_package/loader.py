from __future__ import annotations

import json
from pathlib import Path


PACKAGE_PATH = Path(__file__).with_name("package.json")


def load_package(path: Path = PACKAGE_PATH) -> dict:
    package = json.loads(path.read_text(encoding="utf-8"))
    required = {"schema", "package", "target", "task_boundary", "fixed_rules", "slots", "profiles"}
    missing = sorted(required - package.keys())
    if missing:
        raise ValueError(f"policy package is missing fields: {', '.join(missing)}")
    slot_ids = [item["id"] for item in package["slots"]]
    if len(slot_ids) != len(set(slot_ids)):
        raise ValueError("policy package contains duplicate slot ids")
    return package
