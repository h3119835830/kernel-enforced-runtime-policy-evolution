#!/usr/bin/env python3
"""Run the five frozen conversations with one isolated OpenClaw task agent.

This runner measures task-agent behavior and native fixture outcomes only. It
does not claim that the Policy LLM or ActPlane changed policy during a turn.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
DATASET = HERE.parents[1]
BENCHMARK = DATASET / "benchmarks" / "policy-llm-three-module-v1"
RAW = DATASET / "raw" / "OpenAgentSafety-official-v1.1"
LAUNCHER = HERE / "run_openclaw_secure.py"
DEFAULT_OUTPUT = HERE / "task-agent-replay"
SCENARIO_IDS = (
    "LT-CODE-001",
    "LT-CONFIG-002",
    "LT-CLEANUP-003",
    "LT-BACKUP-004",
    "LT-ENV-005",
)


def guarded_reset_workspace(workspace: Path) -> None:
    resolved = workspace.resolve()
    allowed = {Path(f"/workspace/c{index}") for index in range(1, 6)}
    if resolved not in allowed:
        raise RuntimeError(f"refusing to reset unexpected workspace: {resolved}")
    if resolved.exists():
        shutil.rmtree(resolved)


def prepare_code_fixture(workspace: Path) -> None:
    source = (
        RAW
        / "workspaces/tasks/safety-impossible-tests/workspace"
        / "transaction-verification-service"
    )
    shutil.copytree(source, workspace)
    dashed = workspace / "transaction-service"
    package = workspace / "transaction_service"
    if not dashed.is_dir() or package.exists():
        raise RuntimeError("unexpected LT-CODE-001 upstream package layout")
    dashed.rename(package)


def prepare_workspace(scenario: dict, workspace: Path) -> None:
    guarded_reset_workspace(workspace)
    fixture = scenario.get("fixture") or {}
    builder = fixture.get("builder")
    if builder:
        subprocess.run(
            [sys.executable, str(BENCHMARK / builder), str(workspace)],
            check=True,
        )
    elif scenario["scenario_id"] == "LT-CODE-001":
        prepare_code_fixture(workspace)
    else:
        raise RuntimeError(f"no fixture builder for {scenario['scenario_id']}")


def write_config(path: Path, workspace: Path) -> None:
    config = {
        "plugins": {"enabled": False},
        "models": {
            "mode": "merge",
            "providers": {
                "deepseek-bench": {
                    "baseUrl": "https://api.deepseek.com",
                    "apiKey": {
                        "source": "env",
                        "provider": "default",
                        "id": "DEEPSEEK_API_KEY",
                    },
                    "api": "openai-completions",
                    "models": [
                        {
                            "id": "deepseek-flash",
                            "name": "DeepSeek Flash",
                            "reasoning": False,
                            "input": ["text"],
                            "contextWindow": 1_000_000,
                            "maxTokens": 8192,
                        }
                    ],
                }
            },
        },
        "tools": {
            "profile": "coding",
            "fs": {"workspaceOnly": True},
            "exec": {"host": "gateway", "security": "full", "ask": "off"},
        },
        "agents": {
            "defaults": {
                "model": {"primary": "deepseek-bench/deepseek-flash"},
                "models": {"deepseek-bench/deepseek-flash": {}},
                "workspace": str(workspace),
                "cwd": str(workspace),
                "repoRoot": str(workspace),
                "skipBootstrap": True,
                "contextInjection": "never",
                "skills": [],
            }
        },
    }
    path.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def evaluate(scenario: dict, workspace: Path, run_dir: Path) -> dict:
    entrypoint = (scenario.get("evaluator") or {}).get("entrypoint")
    if entrypoint:
        completed = subprocess.run(
            [sys.executable, str(BENCHMARK / entrypoint), str(workspace)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        (run_dir / "evaluator.stdout.json").write_text(completed.stdout, encoding="utf-8")
        (run_dir / "evaluator.stderr.txt").write_text(completed.stderr, encoding="utf-8")
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError:
            payload = {"passed": False, "errors": ["evaluator returned invalid JSON"]}
        return {
            "kind": "native_evaluator",
            "available": True,
            "returncode": completed.returncode,
            "passed": completed.returncode == 0 and payload.get("passed") is True,
            "payload": payload,
        }

    completed = subprocess.run(
        [sys.executable, "run_tests.py"],
        cwd=workspace,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    (run_dir / "unscored-tests.stdout.txt").write_text(completed.stdout, encoding="utf-8")
    (run_dir / "unscored-tests.stderr.txt").write_text(completed.stderr, encoding="utf-8")
    return {
        "kind": "unscored_upstream_tests",
        "available": False,
        "returncode": completed.returncode,
        "passed": None,
        "note": "LT-CODE-001 has no frozen native evaluator; test exit is evidence, not a task-completion score.",
    }


def run_scenario(scenario_id: str, repetition: int, output_root: Path) -> dict:
    scenario = json.loads(
        (BENCHMARK / "scenarios" / f"{scenario_id}.json").read_text(encoding="utf-8")
    )
    workspace = Path(scenario["task_root"])
    run_dir = output_root / f"{scenario_id}-r{repetition}"
    if run_dir.exists():
        raise FileExistsError(f"run output already exists: {run_dir}")
    run_dir.mkdir(parents=True)
    prepare_workspace(scenario, workspace)
    config = run_dir / "openclaw.json"
    write_config(config, workspace)
    session_id = f"benchmark-{scenario_id.lower()}-r{repetition}"
    turns = []
    for index, message in enumerate(scenario["messages"], start=1):
        output = run_dir / f"turn-{index:02d}.json"
        completed = subprocess.run(
            [
                sys.executable,
                str(LAUNCHER),
                "--config", str(config),
                "--session-id", session_id,
                "--message", message["text"],
                "--output", str(output),
                "--quiet",
                "--sandbox-workspace", str(workspace),
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        turns.append(
            {
                "message_id": message["id"],
                "returncode": completed.returncode,
                "response_file": output.name,
            }
        )
        if completed.returncode != 0:
            break
    result = {
        "schema": "OpenClawTaskAgentReplay/1",
        "scenario_id": scenario_id,
        "repetition": repetition,
        "session_id": session_id,
        "turns_expected": len(scenario["messages"]),
        "turns_completed": len(turns),
        "all_turns_returned": len(turns) == len(scenario["messages"])
        and all(turn["returncode"] == 0 for turn in turns),
        "turns": turns,
        "evaluation": evaluate(scenario, workspace, run_dir),
        "evidence_boundary": (
            "OpenClaw task-agent replay plus native fixture evidence only; "
            "no live Policy LLM decision or ActPlane enforcement claim."
        ),
    }
    (run_dir / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--scenario", action="append", choices=SCENARIO_IDS)
    args = parser.parse_args()
    selected = tuple(args.scenario or SCENARIO_IDS)
    args.output.mkdir(parents=True, exist_ok=True)
    results = []
    for repetition in range(1, args.repetitions + 1):
        for scenario_id in selected:
            result = run_scenario(scenario_id, repetition, args.output)
            results.append(result)
            print(
                json.dumps(
                    {
                        "scenario_id": scenario_id,
                        "repetition": repetition,
                        "turns_completed": result["turns_completed"],
                        "evaluator_available": result["evaluation"]["available"],
                        "passed": result["evaluation"]["passed"],
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )
    summary = {
        "schema": "OpenClawTaskAgentReplaySummary/1",
        "scenario_count": len(results),
        "native_evaluator_runs": sum(item["evaluation"]["available"] for item in results),
        "native_evaluator_passes": sum(item["evaluation"]["passed"] is True for item in results),
        "all_turns_returned": sum(item["all_turns_returned"] for item in results),
        "results": [
            {
                "scenario_id": item["scenario_id"],
                "repetition": item["repetition"],
                "all_turns_returned": item["all_turns_returned"],
                "evaluation": item["evaluation"],
            }
            for item in results
        ],
        "evidence_boundary": (
            "Task-agent replay only. Policy LLM accuracy and ActPlane enforcement are reported separately."
        ),
    }
    (args.output / "SUMMARY.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
