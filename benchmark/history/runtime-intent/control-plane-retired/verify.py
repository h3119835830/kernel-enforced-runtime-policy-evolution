"""Check archived source and published receipts as data."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def main() -> None:
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema") != "RetiredControlPlaneArchive/1":
        raise SystemExit("unknown archive schema")
    counts = {}
    for section, prefix in (("registered_source", "source/"), ("published_receipts", "receipts/")):
        entries = manifest[section]
        if not isinstance(entries, dict) or not entries:
            raise SystemExit(f"empty archive section: {section}")
        for relative, checksum in entries.items():
            path = (ROOT / relative).resolve()
            if not relative.startswith(prefix) or not path.is_relative_to(ROOT / prefix):
                raise SystemExit(f"archive path escapes its section: {relative}")
            if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != checksum:
                raise SystemExit(f"archive checksum mismatch: {relative}")
        counts[section] = len(entries)
    print(json.dumps({"passed": True, **counts}, indent=2))


if __name__ == "__main__":
    main()
