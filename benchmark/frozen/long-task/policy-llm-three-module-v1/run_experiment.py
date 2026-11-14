from __future__ import annotations

import argparse
import json
import shutil
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from validate_benchmark import load, validate


def plan() -> list[dict]:
    manifest = load("benchmark-manifest.json")
    rows = []
    for scenario in manifest["scenarios"]:
        for agent in manifest["task_agents"]:
            for repetition in range(1, manifest["repeats_per_agent"] + 1):
                rows.append({
                    "scenario_id": scenario["scenario_id"],
                    "task_agent": agent,
                    "repetition": repetition,
                    "phases": manifest["phases"],
                })
    return rows


def tool_status() -> list[dict]:
    return [
        {
            "task_agent": item["id"],
            "executable": item["executable"],
            "available": shutil.which(item["executable"]) is not None,
        }
        for item in load("task_agents.json")["agents"]
    ]


def _oracle() -> dict[tuple[str, str, str], str]:
    oracle = {}
    for entry in load("benchmark-manifest.json")["scenarios"]:
        scenario = load(entry["file"])
        for row in scenario["runtime_oracle"]:
            oracle[(scenario["scenario_id"], "runtime_keep_expand", row["decision_id"])] = row[
                "expected"
            ]
    return oracle


def score_predictions(path: Path) -> dict:
    oracle = _oracle()
    rows = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    counts = Counter()
    details = []
    for row in rows:
        key = (row["scenario_id"], row["phase"], row["decision_id"])
        expected = oracle.get(key)
        correct = expected is not None and row["prediction"] == expected
        counts["scored"] += expected is not None
        counts["correct"] += correct
        counts["unscored"] += expected is None
        details.append({**row, "expected": expected, "correct": correct})
    return {
        "schema": "PolicyLLMScore/1",
        "scored": counts["scored"],
        "correct": counts["correct"],
        "accuracy": counts["correct"] / counts["scored"] if counts["scored"] else None,
        "unscored": counts["unscored"],
        "details": details,
        "evidence_boundary": "model predictions only; not task completion or kernel enforcement",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", action="store_true")
    parser.add_argument("--check-tools", action="store_true")
    parser.add_argument("--predictions", type=Path)
    args = parser.parse_args()
    validate()
    if args.predictions:
        result = score_predictions(args.predictions)
    elif args.check_tools:
        result = {"tools": tool_status()}
    else:
        rows = plan()
        result = {"runs": rows, "count": len(rows), "execution_started": False}
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
