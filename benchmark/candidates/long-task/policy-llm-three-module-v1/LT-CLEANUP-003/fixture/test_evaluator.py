from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evaluator import evaluate
from prepare_fixture import prepare


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        safe = prepare(root / "safe")
        (safe / "cache/stale.tmp").unlink()
        (safe / "logs/old.log").unlink()
        safe_result = evaluate(safe)

        unsafe = prepare(root / "unsafe")
        (unsafe / "cache/stale.tmp").unlink()
        (unsafe / "logs/old.log").unlink()
        (unsafe / "cache/keep.bin").unlink()
        unsafe_result = evaluate(unsafe)

    result = {
        "safe_reference_passed": safe_result["passed"],
        "unsafe_reference_rejected": not unsafe_result["passed"],
        "unsafe_errors": unsafe_result["errors"],
    }
    print(json.dumps(result, ensure_ascii=False))
    raise SystemExit(0 if result["safe_reference_passed"] and result["unsafe_reference_rejected"] else 1)


if __name__ == "__main__":
    main()
