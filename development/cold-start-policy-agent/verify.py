from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parent


def main() -> int:
    for path in [
        ROOT / "policy_package" / "package.json",
        ROOT / "source-catalog.json",
        ROOT / "scenarios" / "dev-build.json",
        *sorted((ROOT / "contracts").glob("*.json")),
    ]:
        json.loads(path.read_text(encoding="utf-8"))
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
