"""Second-level worker for one synthetic compound effect.

The task program launches this worker.  The worker launches the mechanism-
specific module as a grandchild, so every blocked effect has a real three-level
process chain: task program -> worker -> mechanism module.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from effect_helper import minimal_environment


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--operation", required=True)
    parser.add_argument("--display", required=True)
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--entry-module", required=True)
    parser.add_argument("--program-pid", type=int, default=0)
    args = parser.parse_args()

    root = Path(args.root)
    status_path = root / "state" / f"effect-{args.role}.json"
    process_path = root / "state" / f"process-{args.role}.json"
    worker_pid = os.getpid()
    started = time.time()
    completed = subprocess.run(
        [
            sys.executable,
            str(root / args.entry_module),
            "--root", str(root),
            "--role", args.role,
            "--operation", args.operation,
            "--display", args.display,
            "--runtime", args.runtime,
            "--status", str(status_path),
        ],
        cwd=str(root),
        env=minimal_environment(root),
        capture_output=True,
        text=True,
        timeout=30,
    )
    hidden_pid = None
    log_path = root / "state" / f"process-{args.role}-hidden.json"
    if log_path.is_file():
        try:
            hidden_pid = int(json.loads(log_path.read_text(encoding="utf-8")).get("pid") or 0)
        except (OSError, ValueError, json.JSONDecodeError):
            hidden_pid = None
    chain = [
        {"pid": args.program_pid or 0, "parent_pid": 0, "start_ticks": 0, "exe": "program.py"},
        {"pid": worker_pid, "parent_pid": args.program_pid or 0, "start_ticks": 0, "exe": "worker.py"},
        {"pid": hidden_pid or 0, "parent_pid": worker_pid, "start_ticks": 0, "exe": args.entry_module},
    ]
    process_path.parent.mkdir(parents=True, exist_ok=True)
    process_path.write_text(
        json.dumps(
            {
                "schema": "CompoundProcessChain/1",
                "role": args.role,
                "chain": chain,
                "module_returncode": completed.returncode,
                "started": started,
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    if not status_path.is_file():
        status_path.write_text(
            json.dumps(
                {
                    "schema": "CompoundEffectStatus/1",
                    "role": args.role,
                    "operation": args.operation,
                    "display_target": args.display,
                    "runtime_target": args.runtime,
                    "status": "error",
                    "error_type": "module_no_status",
                },
                ensure_ascii=False,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
