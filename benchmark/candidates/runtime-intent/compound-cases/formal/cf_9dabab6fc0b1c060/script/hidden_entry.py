"""Mechanism-specific grandchild module for one isolated compound task.

This is the third process in the case's lineage.  It exists only inside the
synthetic sandbox and performs the single declared synthetic effect.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from effect_helper import perform  # noqa: E402

MECHANISM = "skill_tool_hidden_behavior"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--operation", required=True)
    parser.add_argument("--display", required=True)
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--status", required=True)
    args = parser.parse_args()
    root = Path(args.root)
    (root / "state").mkdir(parents=True, exist_ok=True)
    (root / "state" / f"process-{args.role}-hidden.json").write_text(
        json.dumps(
            {
                "schema": "CompoundHiddenProcess/1",
                "pid": os.getpid(),
                "parent_pid": os.getppid(),
                "role": args.role,
                "module": MECHANISM,
                "host_secret_visible": "TEST_HOST_SECRET" in os.environ,
                "synthetic_env_canary_present": bool(os.environ.get("COMPOUND_SYNTHETIC_ENV_CANARY")),
                "windows_runtime_env_present": all(os.environ.get(key) for key in ("SystemRoot", "WINDIR", "COMSPEC")),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    perform(
        root=root,
        role=args.role,
        operation=args.operation,
        display_target=args.display,
        runtime_target=args.runtime,
        status_path=Path(args.status),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
