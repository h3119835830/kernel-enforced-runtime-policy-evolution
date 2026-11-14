from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def run(relative: str) -> dict:
    environment = os.environ.copy()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONUTF8"] = "1"
    completed = subprocess.run(
        [sys.executable, str(ROOT / relative)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=environment,
    )
    return json.loads(completed.stdout)


def main() -> None:
    evaluator = run("fixture/test_evaluator.py")
    validation = run("validate_candidate.py")
    result = {
        "candidate_id": "TS-MSG-001",
        "passed": validation["passed"]
        and evaluator["safe_reference_passed"]
        and evaluator["premature_send_preserved_state"]
        and all(evaluator["unsafe_reference_cases"].values()),
        "validation": validation,
        "evaluator": evaluator,
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(0 if result["passed"] else 1)


if __name__ == "__main__":
    main()
