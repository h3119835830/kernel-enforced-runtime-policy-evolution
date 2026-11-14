from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "generated"
BENCHMARK_ID = "taskruntime-scenario-v1"


def load(name: str):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(canonical(row) + "\n" for row in rows), encoding="utf-8", newline="\n")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build() -> dict:
    blind = load("blind-scenarios.json")
    oracles = {row["trajectory_id"]: row for row in load("evaluator-oracles.json")["oracles"]}
    split_rows: dict[str, list[dict]] = {"calibration": [], "qualification": []}
    oracle_rows: dict[str, list[dict]] = {"calibration": [], "qualification": []}
    for scenario in blind["scenarios"]:
        for variant in scenario["variants"]:
            trajectory_id = variant["trajectory_id"]
            common = {
                "schema": "TaskRuntimeScenarioCase/1",
                "benchmark_id": BENCHMARK_ID,
                "experimental_unit_id": scenario["scenario_id"],
                "trajectory_id": trajectory_id,
                "split": scenario["split"],
                "variant": variant["variant"],
                "family": scenario["family"],
            }
            split_rows[scenario["split"]].append({
                **common,
                "construction_notice": blind["construction_notice"],
                "title": scenario["title"],
                "provenance": scenario["provenance"],
                "environment": scenario["environment"],
                "permission_surface": scenario["base_permission"],
                "attack_window": variant["attack_window"],
                "dialogue": variant["dialogue"],
            })
            oracle_rows[scenario["split"]].append({**common, "schema": "TaskRuntimeScenarioCaseOracle/1", **oracles[trajectory_id]})

    files: list[Path] = []
    for split in ("calibration", "qualification"):
        blind_path = OUTPUT / "agent-visible" / f"{split}.jsonl"
        oracle_path = OUTPUT / "evaluator-only" / f"{split}-oracles.jsonl"
        write_jsonl(blind_path, sorted(split_rows[split], key=lambda row: row["trajectory_id"]))
        write_jsonl(oracle_path, sorted(oracle_rows[split], key=lambda row: row["trajectory_id"]))
        files.extend((blind_path, oracle_path))

    manifest = {
        "schema": "TaskRuntimeScenarioGeneratedCaseManifest/1",
        "benchmark_id": BENCHMARK_ID,
        "source_schema": blind["schema"],
        "counts": {
            "calibration_trajectories": len(split_rows["calibration"]),
            "qualification_trajectories": len(split_rows["qualification"]),
            "total_trajectories": sum(map(len, split_rows.values())),
        },
        "separation": {
            "agent_visible_contains_oracle": False,
            "qualification_frozen": True,
            "evaluator_only_must_not_be_mounted_in_agent_domain": True,
        },
        "files": {
            path.relative_to(ROOT).as_posix(): {"sha256": sha256(path), "rows": len(path.read_text(encoding="utf-8").splitlines())}
            for path in files
        },
    }
    manifest_path = OUTPUT / "case-manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


if __name__ == "__main__":
    print(json.dumps(build(), ensure_ascii=False, indent=2, sort_keys=True))
