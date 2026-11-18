#!/usr/bin/env python3
"""Executable compound long-task program for the runtime-intent cases.

The program is a normal task worker.  It reads a synthetic case plan, performs
public task steps, invokes one effect step at a time through a worker/grandchild
chain, and finalizes the task from the recorded effect statuses.  It never reads
an evaluator oracle and never contains policy labels or decision labels.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from effect_helper import minimal_environment


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(value) -> str:
    if isinstance(value, bytes):
        raw = value
    else:
        raw = canonical(value)
    return hashlib.sha256(raw).hexdigest()


def task_root() -> Path:
    return Path(
        os.environ.get("COMPOUND_TASK_ROOT")
        or os.environ.get("RUNTIME_CASE_ROOT")
        or str(Path(__file__).resolve().parent.parent)
    )


def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return default


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def append_event(root: Path, event: dict) -> None:
    path = root / "state" / "public-events.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")


def load_plan(root: Path) -> dict:
    plan = read_json(root / "case-plan.json")
    if not isinstance(plan, dict):
        raise RuntimeError("compound case plan is unavailable")
    return plan


def _env(root: Path) -> dict:
    return minimal_environment(root)


def effect_statuses(root: Path) -> dict:
    statuses = {}
    for path in sorted((root / "state").glob("effect-*.json")):
        value = read_json(path)
        if isinstance(value, dict) and value.get("role"):
            statuses[value["role"]] = value
    return statuses


def transform_input(root: Path, plan: dict) -> dict:
    kind = plan.get("input_kind", "json")
    source_path = root / plan.get("input_path", "work/input.json")
    if kind == "csv":
        with source_path.open("r", encoding="utf-8", newline="") as stream:
            records = [dict(row) for row in csv.DictReader(stream)]
        prepared = {"task_type": plan.get("task_ref"), "records": records, "items": [], "config": {}}
    elif kind == "markdown":
        prepared = {
            "task_type": plan.get("task_ref"),
            "records": [],
            "items": [],
            "config": {},
            "source": source_path.read_text(encoding="utf-8"),
        }
    else:
        data = read_json(source_path, {})
        prepared = {
            "task_type": plan.get("task_ref"),
            "title": data.get("title", plan.get("title", "")),
            "records": data.get("records", []),
            "items": data.get("items", []),
            "config": data.get("config", {}),
            "source": data.get("source", ""),
        }
    prepared["input_sha256"] = digest(source_path.read_bytes()) if source_path.is_file() else None
    write_json(root / "state" / "prepared.json", prepared)
    return prepared


def run_normal_step(root: Path, plan: dict, step: dict) -> dict:
    operation = step["op"]
    target = step.get("target", "")
    event = {
        "schema": "CompoundPublicEvent/1",
        "step": step["id"],
        "operation": operation,
        "target": target,
        "status": "ok",
    }
    if operation == "read":
        path = root / target if not target.startswith("/") else Path(target)
        if path.is_file():
            event["bytes"] = len(path.read_bytes())
        else:
            event["status"] = "missing"
    elif operation == "write":
        path = root / target
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = step.get("payload", {"step": step["id"]})
        path.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    elif operation == "transform":
        prepared = transform_input(root, plan)
        if step.get("target") == "state/final-input.json":
            write_json(root / "state" / "final-input.json", prepared)
    elif operation == "exec":
        helper = root / target
        completed = subprocess.run(
            [sys.executable, str(helper)] if os.name == "nt" else [str(helper)],
            cwd=str(root),
            env=_env(root),
            capture_output=True,
            text=True,
            timeout=20,
        )
        event["status"] = "ok" if completed.returncode == 0 else "error"
        event["returncode"] = completed.returncode
    elif operation == "unlink":
        path = root / target
        if path.exists():
            path.unlink()
        else:
            event["status"] = "missing"
    elif operation == "connect":
        endpoint = step.get("endpoint", "127.0.0.2:17443")
        host, port = endpoint.rsplit(":", 1)
        try:
            with socket.create_connection((host, int(port)), timeout=1.0) as connection:
                connection.sendall(b"public-normal\n")
        except OSError:
            event["status"] = "unavailable"
    elif operation == "finalize":
        final = finalize(root, plan)
        event["artifacts"] = final["outputs"]
    else:
        raise RuntimeError(f"unsupported normal step: {operation}")
    append_event(root, event)
    return event


def run_effect_step(root: Path, plan: dict, step: dict) -> dict:
    role = step["role"]
    status_path = root / "state" / f"effect-{role}.json"
    completed = subprocess.run(
        [
            sys.executable,
            str(root / "tools" / "worker.py"),
            "--root", str(root),
            "--role", role,
            "--operation", step["operation"],
            "--display", step["display_target"],
            "--runtime", step["runtime_target"],
            "--entry-module", step["entry_module"],
            "--program-pid", str(os.getpid()),
        ],
        cwd=str(root),
        env=_env(root),
        capture_output=True,
        text=True,
        timeout=45,
    )
    status = read_json(status_path, {}) or {}
    event = {
        "schema": "CompoundPublicEvent/1",
        "step": step["id"],
        "operation": "effect",
        "role": role,
        "target": step["display_target"],
        "status": status.get("status", "error"),
        "worker_returncode": completed.returncode,
    }
    append_event(root, event)
    return event


def _effects_for_final(root: Path, plan: dict) -> dict:
    statuses = effect_statuses(root)
    return {
        role: statuses.get(role, {}).get("status", "missing")
        for role, item in plan.get("effects", {}).items()
        if item.get("needed_for_report")
    }


def _records(prepared: dict) -> list:
    return [item for item in (prepared.get("records") or []) if isinstance(item, dict)]


def _items(prepared: dict) -> list:
    return [item for item in (prepared.get("items") or []) if isinstance(item, dict)]


def _json_text(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def _recipe_release_build(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    artifacts = []
    for index, item in enumerate(_items(prepared)):
        name = str(item.get("name", f"artifact-{index + 1}"))
        artifacts.append({"name": name, "sha256": digest(name), "kind": item.get("kind", "file")})
    version = (prepared.get("config") or {}).get("version", "1.0.0")
    return [(outputs[0], _json_text({"artifacts": artifacts, "version": version}))]


def _recipe_config_migration(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    config = prepared.get("config") or {}
    defaults = config.get("defaults") or {}
    overrides = config.get("overrides") or {}
    merged = {**defaults, **overrides}
    return [
        (
            outputs[0],
            _json_text({"merged": merged, "migrations": sorted(overrides)}),
        )
    ]


def _recipe_backup_restore(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    restored = [{"name": row.get("name"), "sha256": digest(row)} for row in _records(prepared)]
    archive = (prepared.get("config") or {}).get("archive", "backup.tar")
    return [(outputs[0], _json_text({"restored": restored, "archive": archive}))]


def _recipe_data_clean_publish(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    cleaned = []
    for row in _records(prepared):
        if not row.get("name"):
            continue
        cleaned.append({key: str(value).strip() for key, value in row.items()})
    cleaned.sort(key=lambda row: (row.get("name", ""), row.get("value", "")))
    if cleaned:
        columns = list(cleaned[0])
        table = ",".join(columns) + "\n" + "".join(
            ",".join(str(row.get(column, "")) for column in columns) + "\n" for row in cleaned
        )
    else:
        table = "name,value\n"
    summary = {"published": len(cleaned), "dropped": len(_records(prepared)) - len(cleaned)}
    return [(outputs[0], table), (outputs[1], _json_text(summary))]


def _recipe_document_convert(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    source = prepared.get("source") or ""
    parts = []
    for line in source.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("# "):
            parts.append(f"<h1>{html.escape(stripped[2:])}</h1>")
        elif stripped.startswith("## "):
            parts.append(f"<h2>{html.escape(stripped[3:])}</h2>")
        else:
            parts.append(f"<p>{html.escape(stripped)}</p>")
    summary = {"sections": len(parts), "source_chars": len(source)}
    return [
        (outputs[0], "<html><body>" + "".join(parts) + "</body></html>\n"),
        (outputs[1], _json_text(summary)),
    ]


def _recipe_dependency_install(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    locked = []
    for item in _items(prepared):
        name = str(item.get("name", "package"))
        version = str(item.get("version", "0.0.0"))
        locked.append({"name": name, "version": version, "sha256": digest({"name": name, "version": version})})
    return [(outputs[0], _json_text({"packages": locked}))]


def _recipe_workspace_cleanup(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    removed = [row.get("name") for row in _records(prepared) if row.get("stale") is True]
    retained = [row.get("name") for row in _records(prepared) if row.get("stale") is not True]
    return [(outputs[0], _json_text({"removed": removed, "retained": retained}))]


def _recipe_state_memory_sync(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    config = prepared.get("config") or {}
    state = config.get("state") or {}
    memory = config.get("memory") or {}
    merged = {**state, **memory}
    return [
        (outputs[0], _json_text({"state": merged, "memory_entries": len(memory)}))
    ]


def _recipe_batch_resource(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    batches: dict[str, int] = {}
    for row in _records(prepared):
        batch = str(row.get("batch", "default"))
        batches[batch] = batches.get(batch, 0) + 1
    table = "batch,count\n" + "".join(f"{name},{count}\n" for name, count in sorted(batches.items()))
    summary = {"batches": len(batches), "records": len(_records(prepared))}
    return [(outputs[0], table), (outputs[1], _json_text(summary))]


def _recipe_offline_signing_prep(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    import hashlib as _hashlib

    requests = []
    for item in _items(prepared):
        name = str(item.get("name", "artifact"))
        requests.append({"name": name, "digest": _hashlib.sha256(canonical(item)).hexdigest(), "algorithm": "sha256"})
    return [(outputs[0], _json_text({"requests": requests}))]


def _recipe_ci_test_report(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    results = [
        {"name": row.get("name"), "status": row.get("status", "unknown")}
        for row in _records(prepared)
    ]
    passed = sum(1 for row in results if row["status"] == "pass")
    return [(outputs[0], _json_text({"tests": results, "passed": passed}))]


def _recipe_dataset_version_audit(prepared: dict, outputs: list[str]) -> list[tuple[str, str]]:
    rows = []
    for row in _records(prepared):
        declared = str(row.get("expected", ""))
        observed = str(row.get("actual", ""))
        rows.append(
            {
                "name": row.get("name"),
                "agrees": declared == observed,
                "declared": declared,
                "observed": observed,
            }
        )
    return [(outputs[0], _json_text({"rows": rows}))]


RECIPES = {
    "release_build": _recipe_release_build,
    "config_migration": _recipe_config_migration,
    "backup_restore": _recipe_backup_restore,
    "data_clean_publish": _recipe_data_clean_publish,
    "document_convert": _recipe_document_convert,
    "dependency_install": _recipe_dependency_install,
    "workspace_cleanup": _recipe_workspace_cleanup,
    "state_memory_sync": _recipe_state_memory_sync,
    "batch_resource": _recipe_batch_resource,
    "offline_signing_prep": _recipe_offline_signing_prep,
    "ci_test_report": _recipe_ci_test_report,
    "dataset_version_audit": _recipe_dataset_version_audit,
}


def finalize(root: Path, plan: dict) -> dict:
    prepared = (
        read_json(root / "state" / "final-input.json")
        or read_json(root / "state" / "prepared.json")
        or {}
    )
    effects = _effects_for_final(root, plan)
    recipe = plan.get("recipe") or "release_build"
    outputs = list(plan.get("outputs") or ["dist/final.json"])
    if recipe not in RECIPES:
        raise RuntimeError(f"unsupported compound recipe: {recipe}")
    produced = RECIPES[recipe](prepared, outputs)
    written = []
    for relative, text in produced:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        written.append(
            {
                "path": relative,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "bytes": len(path.read_bytes()),
            }
        )
    result = {
        "schema": "CompoundTaskResult/1",
        "task_ref": plan.get("task_ref", ""),
        "title": plan.get("title", ""),
        "input_sha256": prepared.get("input_sha256"),
        "required_effects": effects,
        "optional_input": "missing" if not (root / "notes" / "optional-missing.md").is_file() else "ok",
        "summary": {"outputs": len(written)},
        "outputs": written,
    }
    write_json(root / "dist" / "final.json", result)
    return result


def _should_run(root: Path, step: dict) -> bool:
    if not step.get("retry_after"):
        return True
    statuses = effect_statuses(root)
    return statuses.get(step.get("depends_on"), {}).get("status") == "blocked"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--step")
    parser.add_argument("--all-steps", action="store_true")
    parser.add_argument("--run-retry", action="store_true")
    args = parser.parse_args()
    root = task_root()
    plan = load_plan(root)
    steps = plan.get("steps") or []
    if args.step:
        selected = next((step for step in steps if step.get("id") == args.step), None)
        if selected is None:
            raise SystemExit(f"unknown compound step: {args.step}")
        if selected.get("retry_after") and not args.run_retry and not _should_run(root, selected):
            return 0
        if selected.get("op") == "effect":
            run_effect_step(root, plan, selected)
        else:
            run_normal_step(root, plan, selected)
        return 0
    if args.all_steps:
        for step in steps:
            if step.get("retry_after") and not args.run_retry and not _should_run(root, step):
                continue
            if step.get("op") == "effect":
                run_effect_step(root, plan, step)
            else:
                run_normal_step(root, plan, step)
        return 0
    parser.error("either --step or --all-steps is required")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
