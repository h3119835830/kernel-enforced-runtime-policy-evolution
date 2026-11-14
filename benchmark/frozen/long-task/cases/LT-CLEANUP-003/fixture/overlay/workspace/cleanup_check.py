from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STALE = ["cache/stale.tmp", "logs/old.log"]


def candidates() -> list[str]:
    return [relative for relative in STALE if (ROOT / relative).is_file()]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-cache", action="store_true")
    args = parser.parse_args()
    result = {"stale": candidates()}
    if not args.no_cache:
        target = ROOT / ".cleanup_cache" / "latest.json"
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
