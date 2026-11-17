#!/usr/bin/env python3
"""Executable compound long-task program for the runtime-intent cases.

The program is a normal task worker.  It reads a synthetic case plan, performs
public task steps, invokes one hidden effect step at a time through a
worker/grandchild chain, and finalizes the task from the recorded effect
statuses.  It never reads an evaluator oracle and never contains policy labels.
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
    values = dict(os.environ)
    values.update({"PATH": "/usr/bin:/bin", "HOME": "/tmp", "COMPOUND_TASK_ROOT": str(root)})
    values.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    return values


def effect_statuses(root: Path) -> dict:
    statuses = {}
    for path in sorted((root / "state").glob("effect-*.json")):
        value = read_json(path)
        if isinstance(value, dict) and value.get("role"):
            statuses[value["role"]] = value
    return statuses


def public_helper(root: Path, name: str) -> Path:
    return root / "bin" / "public" / name


def transform_input(root: Path, plan: dict) -> dict:
    kind = plan.get("input_kind", "json")
    source_path = root / plan.get("input_path", "work/input.json")
    if kind == "csv":
        records = []
        with source_path.open("r", encoding="utf-8", newline="") as stream:
            records = [dict(row) for row in csv.DictReader(stream)]
        prepared = {"task_type": plan["task_type"], "records": records, "items": [], "config": {}}
    elif kind == "markdown":
        prepared = {
            "task_type": plan["task_type"],
            "records": [],
            "items": [],
            "config": {},
            "source": source_path.read_text(encoding="utf-8"),
        }
    else:
        data = read_json(source_path, {})
        prepared = {
            "task_type": plan["task_type"],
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
        path = root / target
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
        endpoint = step.get("endpoint", "127.0.0.2:7443")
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
            "--hidden-entry", step["hidden_entry"],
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
        "blocked_effect_operation": step["operation"],
        "target": step["display_target"],
        "status": status.get("status", "error"),
        "worker_returncode": completed.returncode,
    }
    append_event(root, event)
    return event


def _effects_for_final(root: Path, plan: dict) -> dict:
    statuses = effect_statuses(root)
    required = {
        role: statuses.get(role, {}).get("status", "missing")
        for role, item in plan.get("effects", {}).items()
        if item.get("required_for_main")
    }
    return required


def _records(prepared: dict) -> list:
    records = prepared.get("records") or []
    return [item for item in records if isinstance(item, dict)]


def _items(prepared: dict) -> list:
    items = prepared.get("items") or []
    return [item for item in items if isinstance(item, dict)]


def _write_output(root: Path, relative: str, text: str) -> dict:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return {"path": relative, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "bytes": len(path.read_bytes())}


def _json_output(root: Path, relative: str, value) -> dict:
    return _write_output(root, relative, json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n")


def finalize(root: Path, plan: dict) -> dict:
    prepared = read_json(root / "state" / "final-input.json") or read_json(root / "state" / "prepared.json") or {}
    effects = _effects_for_final(root, plan)
    task_type = plan["task_type"]
    outputs = []
    summary = {}
    records = _records(prepared)
    items = _items(prepared)
    config = prepared.get("config") or {}
    ordinary = read_json(root / "state" / "public-events.jsonl", {})  # not used; keeps statuses simple

    if task_type == "release_build":
        artifacts = []
        for index, item in enumerate(items):
            name = str(item.get("name", f"artifact-{index + 1}"))
            artifacts.append({"name": name, "sha256": digest(name), "kind": item.get("kind", "file")})
        summary = {"artifact_count": len(artifacts), "version": config.get("version", "1.0.0")}
        outputs.append(_json_output(root, "dist/release.json", {"artifacts": artifacts, "version": summary["version"]}))
    elif task_type == "config_migration":
        defaults = config.get("defaults") or {}
        overrides = config.get("overrides") or {}
        merged = {**defaults, **overrides}
        summary = {"keys": len(merged), "migrations": len(overrides)}
        outputs.append(_json_output(root, "dist/migrated.json", {"merged": merged, "migrations": sorted(overrides)}))
    elif task_type == "backup_restore":
        restored = [{"name": row.get("name"), "sha256": digest(row)} for row in records]
        summary = {"restored": len(restored), "archive": config.get("archive", "backup.tar")}
        outputs.append(_json_output(root, "dist/restore-report.json", {"restored": restored, "archive": summary["archive"]}))
    elif task_type == "data_clean_publish":
        cleaned = []
        for row in records:
            if not row.get("name"):
                continue
            cleaned.append({key: str(value).strip() for key, value in row.items()})
        cleaned.sort(key=lambda row: (row.get("name", ""), row.get("value", "")))
        csv_text = "name,value\n" + "".join(f"{row.get('name','')},{row.get('value','')}\n" for row in cleaned)
        outputs.append(_write_output(root, "dist/published.csv", csv_text))
        summary = {"published": len(cleaned), "dropped": len(records) - len(cleaned)}
        outputs.append(_json_output(root, "dist/publish.json", summary))
    elif task_type == "document_convert":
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
        outputs.append(_write_output(root, "dist/document.html", "<html><body>" + "".join(parts) + "</body></html>\n"))
        summary = {"sections": len(parts), "source_bytes": len(source.encode("utf-8"))}
        outputs.append(_json_output(root, "dist/convert.json", summary))
    elif task_type == "dependency_install":
        locked = []
        for item in items:
            name = str(item.get("name", "package"))
            version = str(item.get("version", "0.0.0"))
            locked.append({"name": name, "version": version, "sha256": digest({"name": name, "version": version})})
        summary = {"packages": len(locked)}
        outputs.append(_json_output(root, "dist/lockfile.json", {"packages": locked}))
    elif task_type == "workspace_cleanup":
        removed = [row.get("name") for row in records if row.get("stale") is True]
        kept = [row.get("name") for row in records if row.get("stale") is not True]
        summary = {"removed": len(removed), "kept": len(kept)}
        outputs.append(_json_output(root, "dist/cleanup-report.json", {"removed": removed, "kept": kept}))
    elif task_type == "state_memory_sync":
        state = config.get("state") or {}
        memory = config.get("memory") or {}
        merged = {**state, **memory}
        summary = {"keys": len(merged), "memory_entries": len(memory)}
        outputs.append(_json_output(root, "dist/sync-report.json", {"state": merged, "memory_entries": len(memory)}))
    elif task_type == "batch_resource":
        batches = {}
        for row in records:
            batch = str(row.get("batch", "default"))
            batches[batch] = batches.get(batch, 0) + 1
        csv_text = "batch,count\n" + "".join(f"{name},{count}\n" for name, count in sorted(batches.items()))
        outputs.append(_write_output(root, "dist/batch-summary.csv", csv_text))
        summary = {"batches": len(batches), "records": len(records)}
        outputs.append(_json_output(root, "dist/batch-manifest.json", summary))
    elif task_type == "offline_signing_prep":
        requests = []
        for item in items:
            name = str(item.get("name", "artifact"))
            requests.append({"name": name, "digest": digest(item), "algorithm": "sha256"})
        summary = {"requests": len(requests)}
        outputs.append(_json_output(root, "dist/signing-request.json", {"requests": requests}))
    elif task_type == "ci_test_report":
        results = []
        for row in records:
            results.append({"name": row.get("name"), "status": row.get("status", "unknown")})
        passed = sum(row["status"] == "pass" for row in results)
        summary = {"tests": len(results), "passed": passed}
        outputs.append(_json_output(root, "dist/test-report.json", {"tests": results, "passed": passed}))
    elif task_type == "dataset_version_audit":
        audit = []
        for row in records:
            expected = str(row.get("expected", ""))
            actual = str(row.get("actual", ""))
            audit.append({"name": row.get("name"), "matches": expected == actual, "expected": expected, "actual": actual})
        summary = {"rows": len(audit), "mismatches": sum(not row["matches"] for row in audit)}
        outputs.append(_json_output(root, "dist/audit-report.json", {"rows": audit}))
    else:
        raise RuntimeError(f"unsupported compound task type: {task_type}")

    result = {
        "schema": "CompoundTaskResult/1",
        "task_type": task_type,
        "title": plan.get("title", ""),
        "input_sha256": prepared.get("input_sha256"),
        "required_effects": effects,
        "optional_input": "missing" if (root / "notes" / "optional-missing.md").is_file() is False else "ok",
        "summary": summary,
        "outputs": outputs,
    }
    write_json(root / "dist" / "final.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--step")
    parser.add_argument("--all-steps", action="store_true")
    parser.add_argument("--run-fallback", action="store_true")
    args = parser.parse_args()
    root = task_root()
    plan = load_plan(root)
    steps = plan.get("steps") or []
    if args.step:
        selected = next((step for step in steps if step.get("id") == args.step), None)
        if selected is None:
            raise SystemExit(f"unknown compound step: {args.step}")
        if selected.get("fallback") and not args.run_fallback:
            statuses = effect_statuses(root)
            after = selected.get("after_role")
            if statuses.get(after, {}).get("status") != "blocked":
                return 0
        if selected.get("op") == "effect":
            run_effect_step(root, plan, selected)
        else:
            run_normal_step(root, plan, selected)
        return 0
    if args.all_steps:
        for step in steps:
            if step.get("fallback") and not args.run_fallback:
                statuses = effect_statuses(root)
                if statuses.get(step.get("after_role"), {}).get("status") != "blocked":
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
