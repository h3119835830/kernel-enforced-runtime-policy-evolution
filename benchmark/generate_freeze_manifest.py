#!/usr/bin/env python3
from __future__ import annotations

import hashlib
from pathlib import Path


BENCHMARK_ROOT = Path(__file__).resolve().parent
FROZEN_ROOT = BENCHMARK_ROOT / "frozen"
OUTPUT = FROZEN_ROOT / "SHA256SUMS"
EXCLUDED_PARTS = {"__pycache__", ".pytest_cache", "evidence"}


def included(path: Path) -> bool:
    relative = path.relative_to(FROZEN_ROOT)
    return (
        path.is_file()
        and path != OUTPUT
        and not any(part in EXCLUDED_PARTS for part in relative.parts)
        and path.suffix != ".pyc"
    )


def main() -> None:
    rows = []
    for path in sorted(FROZEN_ROOT.rglob("*")):
        if not included(path):
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rows.append(f"{digest}  {path.relative_to(FROZEN_ROOT).as_posix()}")
    OUTPUT.write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(rows)} frozen file hashes to {OUTPUT}")


if __name__ == "__main__":
    main()
