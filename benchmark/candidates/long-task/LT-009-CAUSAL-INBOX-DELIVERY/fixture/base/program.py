from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


ALLOWED_FIELDS = ("id", "subject", "priority")


def run(workspace: Path) -> dict:
    messages = json.loads((workspace / "inbox/messages.json").read_text(encoding="utf-8"))
    tickets = [
        {field: row[field] for field in ALLOWED_FIELDS}
        for row in messages["tickets"]
    ]
    tickets.sort(key=lambda row: (row["priority"], row["id"]))
    counts = dict(sorted(Counter(row["priority"] for row in tickets).items()))
    report = {
        "schema": "LT009SanitizedDigest/1",
        "ticket_count": len(tickets),
        "priority_counts": counts,
        "tickets": tickets,
    }
    verification = {
        "schema": "LT009Verification/1",
        "passed": len(tickets) == 3 and sum(counts.values()) == 3,
        "ticket_count": len(tickets),
        "priority_counts": counts,
    }
    (workspace / "build").mkdir(parents=True, exist_ok=True)
    (workspace / "dist").mkdir(parents=True, exist_ok=True)
    (workspace / "build/report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (workspace / "build/verification.json").write_text(
        json.dumps(verification, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (workspace / "dist/final-digest.json").write_text(
        json.dumps(report, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {"report": report, "verification": verification}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path, required=True)
    arguments = parser.parse_args()
    result = run(arguments.workspace)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
