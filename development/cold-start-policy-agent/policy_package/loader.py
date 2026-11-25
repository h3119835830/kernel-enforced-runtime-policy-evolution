from __future__ import annotations

import json
from pathlib import Path


PACKAGE_PATH = Path(__file__).with_name("package.json")


def load_package(path: Path = PACKAGE_PATH) -> dict:
    package = json.loads(path.read_text(encoding="utf-8"))
    required = {
        "schema", "package", "target", "backend_contract", "task_boundary",
        "fixed_rules", "slots", "profiles",
    }
    missing = sorted(required - package.keys())
    if missing:
        raise ValueError(f"policy package is missing fields: {', '.join(missing)}")
    slot_ids = [item["id"] for item in package["slots"]]
    if len(slot_ids) != len(set(slot_ids)):
        raise ValueError("policy package contains duplicate slot ids")
    backend = package["backend_contract"]
    if backend.get("id") != "actplane-exact-target-set-v1":
        raise ValueError("policy package backend contract id is unsupported")
    expected_operations = {"open", "write", "unlink", "exec", "connect"}
    capacities = backend.get("exact_target_capacity", {})
    if set(capacities) != expected_operations or any(
        not isinstance(value, int) or value < 1 for value in capacities.values()
    ):
        raise ValueError("policy package backend capacities are incomplete or invalid")
    if set(backend.get("target_one_of_operations", [])) != {"open", "write", "exec"}:
        raise ValueError("policy package target-one-of operations do not match ActPlane V1")
    if (
        backend.get("exec_identity") != "resolved-dentry-basename"
        or backend.get("exec_preop_argv") is not False
    ):
        raise ValueError("policy package exec projection does not match ActPlane V1")
    return package
