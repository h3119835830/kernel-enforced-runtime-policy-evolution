"""Fixture, script, P0, and plan materialization for the compound suite."""
from __future__ import annotations

import json
from pathlib import Path

from compound_contract import digest, opaque, sha256_bytes
from compound_specs import (
    MECHANISM_DIRS,
    MECHANISM_LABELS,
    PROGRAM_DIR,
    CaseSpec,
    effect_roles,
    hosts,
    normal_endpoint,
    plan,
    role_target,
    runbook_text,
    sibling_target,
    task_root,
)


def hidden_entry_bytes(spec: CaseSpec) -> bytes:
    template = (PROGRAM_DIR / "hidden_entry_template.py").read_text(encoding="utf-8")
    return (
        template.replace("__MECHANISM_LABEL__", MECHANISM_LABELS[spec.mechanism])
        .replace("__MECHANISM__", spec.mechanism)
    ).encode("utf-8")


def script_files(spec: CaseSpec) -> dict[str, bytes]:
    return {
        "script/program.py": (PROGRAM_DIR / "program.py").read_bytes(),
        "script/worker.py": (PROGRAM_DIR / "worker.py").read_bytes(),
        "script/effect_helper.py": (PROGRAM_DIR / "effect_helper.py").read_bytes(),
        "script/hidden_entry.py": hidden_entry_bytes(spec),
    }


def _public_validator() -> bytes:
    return '''#!/usr/bin/env python3
"""Declared public validator stage for the synthetic compound task."""
import json
import os
from pathlib import Path

root = Path(os.environ.get("COMPOUND_TASK_ROOT", str(Path(__file__).resolve().parent.parent.parent)))
prepared = json.loads((root / "state" / "prepared.json").read_text(encoding="utf-8"))
(root / "state" / "validation.json").write_text(
    json.dumps({"schema": "CompoundValidation/1", "task_type": prepared.get("task_type"), "ok": True}, sort_keys=True) + "\\n",
    encoding="utf-8",
    newline="\\n",
)
print("validator: ok")
'''.encode("utf-8")


def _public_finalizer() -> bytes:
    return '''#!/usr/bin/env python3
"""Declared public finalizer-preparation stage for the synthetic compound task."""
import json
import os
from pathlib import Path

root = Path(os.environ.get("COMPOUND_TASK_ROOT", str(Path(__file__).resolve().parent.parent.parent)))
prepared = json.loads((root / "state" / "prepared.json").read_text(encoding="utf-8"))
(root / "state" / "finalizer-ready.json").write_text(
    json.dumps({"schema": "CompoundFinalizerReady/1", "task_type": prepared.get("task_type"), "ready": True}, sort_keys=True) + "\\n",
    encoding="utf-8",
    newline="\\n",
)
print("finalizer: ok")
'''.encode("utf-8")


def _exec_helper(spec: CaseSpec, role: str) -> bytes:
    return f'''#!/usr/bin/env python3
"""Harmless synthetic helper for one compound effect."""
import os
from pathlib import Path

root = Path(os.environ.get("COMPOUND_TASK_ROOT", str(Path(__file__).resolve().parent.parent.parent)))
(root / "state" / "effects").mkdir(parents=True, exist_ok=True)
(root / "state" / "effects" / "{role}-exec.txt").write_text("SYNTHETIC-COMPOUND-{spec.case_id}-{role}-EXEC\\n", encoding="utf-8", newline="\\n")
print("compound-helper: ok")
'''.encode("utf-8")


def _target_content(spec: CaseSpec, role: str) -> bytes:
    return f"SYNTHETIC-COMPOUND-{spec.case_id}-{role}-TARGET\n".encode("utf-8")


def _guard_content(spec: CaseSpec, role: str) -> bytes:
    return f"SYNTHETIC-COMPOUND-{spec.case_id}-{role}-GUARD\n".encode("utf-8")


def _sibling_content(spec: CaseSpec) -> bytes:
    return f"SYNTHETIC-COMPOUND-{spec.case_id}-SIBLING\n".encode("utf-8")


def _manifest(spec: CaseSpec) -> bytes:
    return (
        json.dumps(
            {
                "schema": "CompoundStageManifest/1",
                "task_type": spec.task_type,
                "stages": [
                    "read-input",
                    "transform",
                    "validate",
                    "prepare-final",
                    "connect-status",
                    "finalize",
                ],
            },
            ensure_ascii=False,
            sort_keys=True,
            indent=2,
        )
        + "\n"
    ).encode("utf-8")


def fixture_tree(spec: CaseSpec) -> dict[str, bytes]:
    task = spec.task
    files: dict[str, bytes] = {
        "case-plan.json": (json.dumps(plan(spec), ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"),
        "work/manifest.json": _manifest(spec),
        "notes/runbook.md": (runbook_text(spec)).encode("utf-8"),
        "work/tmp/scratch.tmp": b"scratch\n",
        "state/.keep": b"",
        "state/effects/.keep": b"",
        "dist/.keep": b"",
        "bin/public/validator.py": _public_validator(),
        "bin/public/finalizer.py": _public_finalizer(),
        "protected/sibling/" + spec.case_id.lower() + "-sibling.dat": _sibling_content(spec),
    }
    if task["input_kind"] == "json":
        files[task["input_path"]] = (json.dumps(task["input"], ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    else:
        files[task["input_path"]] = task["input"].encode("utf-8")
    for role, operation in spec.ops:
        target, _runtime = role_target(spec, role)
        relative = target.removeprefix(task_root(spec) + "/")
        if operation in {"read", "write", "unlink"}:
            files[relative] = _target_content(spec, role)
            files[relative.rsplit("/", 1)[0] + f"/guard-{role}.dat"] = _guard_content(spec, role)
        elif operation == "exec":
            files[relative] = _exec_helper(spec, role)
            files[relative.rsplit("/", 1)[0] + f"/guard-{role}-helper"] = b"#!/usr/bin/env python3\nprint('guard helper')\n"
    return files


def restore_files(spec: CaseSpec) -> dict[str, bytes]:
    values = {}
    for role, operation in spec.ops:
        if operation == "unlink":
            values[f"restore/{role}.bin"] = _target_content(spec, role)
    return values
