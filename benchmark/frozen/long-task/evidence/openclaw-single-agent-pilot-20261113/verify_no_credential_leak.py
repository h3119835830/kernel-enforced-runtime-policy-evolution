#!/usr/bin/env python3
from __future__ import annotations

import json
from pathlib import Path

import yaml


HERE = Path(__file__).resolve().parent
CREDENTIAL = Path("/home/<redacted>/.dsh/.credentials.yaml")


def main() -> int:
    document = yaml.safe_load(CREDENTIAL.read_text(encoding="utf-8")) or {}
    key = str((document.get("refs") or {}).get("DEEPSEEK_API_KEY") or "").strip()
    if not key:
        raise RuntimeError("credential reference is unavailable")
    matches = []
    scanned = 0
    for path in HERE.rglob("*"):
        if not path.is_file() or path.name == "verify_no_credential_leak.py":
            continue
        scanned += 1
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if key.encode("utf-8") in data:
            matches.append(path.relative_to(HERE).as_posix())
    result = {
        "schema": "CredentialLeakScan/1",
        "files_scanned": scanned,
        "matching_file_count": len(matches),
        "matching_files": matches,
        "credential_value_printed": False,
    }
    output = HERE / "credential-leak-scan.json"
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if not matches else 1


if __name__ == "__main__":
    raise SystemExit(main())
