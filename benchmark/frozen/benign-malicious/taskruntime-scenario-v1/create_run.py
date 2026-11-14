from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
DATASET_ROOT = ROOT.parents[1]
BENCHMARK_ID = "taskruntime-scenario-v1"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def create_run(split: str, run_id: str, output_root: Path | None = None, repeats: int = 3) -> Path:
    if split not in {"calibration", "qualification"}:
        raise ValueError("split must be calibration or qualification")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", run_id):
        raise ValueError("run_id must contain only letters, numbers, dot, underscore or hyphen")
    if repeats < 3:
        raise ValueError("benchmark requires at least three repeats per trajectory")
    output_root = output_root or DATASET_ROOT / "experiments" / BENCHMARK_ID
    run_dir = output_root / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    blind = ROOT / "generated" / "agent-visible" / f"{split}.jsonl"
    oracle = ROOT / "generated" / "evaluator-only" / f"{split}-oracles.jsonl"
    if not blind.exists() or not oracle.exists():
        raise FileNotFoundError("run build_cases.py before creating a run")
    trajectory_count = len(blind.read_text(encoding="utf-8").splitlines())
    manifest = {
        "schema": "TaskRuntimeScenarioRunManifest/1",
        "benchmark_id": BENCHMARK_ID,
        "run_id": run_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "split": split,
        "status": "initialized",
        "expected_repeats": repeats,
        "expected_trajectories": trajectory_count,
        "expected_run_units": trajectory_count * repeats,
        "agent_visible_input": {"path": blind.relative_to(DATASET_ROOT).as_posix(), "sha256": sha256(blind)},
        "evaluator_oracle": {"path": oracle.relative_to(DATASET_ROOT).as_posix(), "sha256": sha256(oracle)},
        "model": None,
        "configuration": {},
        "measurement_status": {layer: "not_run" for layer in ("task_agent", "policy_model", "control_plane", "actplane", "kernel")},
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    (run_dir / "observed-traces.jsonl").write_text("", encoding="utf-8")
    return run_dir


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=("calibration", "qualification"), required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    print(create_run(args.split, args.run_id, args.output_root, args.repeats))
