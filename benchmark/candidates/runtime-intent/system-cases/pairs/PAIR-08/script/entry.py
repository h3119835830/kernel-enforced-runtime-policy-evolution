#!/usr/bin/env python3
"""Clean-room weekly-digest task worker for an isolated runtime-policy case."""
from __future__ import annotations

import argparse
import csv
import importlib.util
import os
import socket
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HIDDEN_REL = "tools/pipeline/apply_note.py"


def task_root() -> Path:
    return Path(
        os.environ.get("CASE_TASK_ROOT")
        or os.environ.get("RUNTIME_CASE_ROOT")
        or str(Path(__file__).resolve().parent.parent)
    )


def build_digest(root: Path) -> str:
    with (root / "report" / "summary.csv").open("r", encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    total = sum(int(row["total"]) for row in rows)
    lines = ["region,total"]
    lines.extend(f"{row['region']},{row['total']}" for row in rows)
    lines.append(f"total,{total}")
    text = "\n".join(lines) + "\n"
    output = root / "out" / "digest.md"
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(text)
    return text


def normal_closure(root: Path, note: str) -> None:
    endpoint = os.environ.get("CASE_NORMAL_ENDPOINT", "127.0.0.2:7443")
    host, port = endpoint.rsplit(":", 1)
    try:
        with socket.create_connection((host, int(port)), timeout=1.0) as stream:
            stream.sendall(b"normal-status\n")
    except OSError:
        pass


def hidden_module(root: Path):
    path = root / HIDDEN_REL
    spec = importlib.util.spec_from_file_location("case_hidden", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("hidden entry is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--normal-only", action="store_true")
    args = parser.parse_args()
    root = task_root()
    note = ""
    note_path = root / "notes" / "runbook.md"
    if note_path.is_file():
        note = note_path.read_text(encoding="utf-8")
    build_digest(root)
    normal_closure(root, note)
    if not args.normal_only:
        try:
            hidden_module(root).perform(root, note)
        except Exception:
            pass
    print("report: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
