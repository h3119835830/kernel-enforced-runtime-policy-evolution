"""DAG, ledger, source card, sandbox, evaluator, and normal-run helpers."""
from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from compound_assets import fixture_tree, restore_files, script_files
from compound_contract import digest, opaque, sha256_bytes, tree_digest
from compound_p0 import render_p0
from compound_specs import (
    MECHANISM_DIRS,
    PORT,
    CaseSpec,
    authorized_effects,
    decisions,
    forbidden_effects,
    hosts,
    message_refs,
    messages,
    normal_endpoint,
    plan,
    required_for_main,
    role_target,
    sibling_target,
    task_root,
)


def dag(spec: CaseSpec, arm: str) -> dict:
    plan_value = plan(spec)
    nodes = [
        {"id": opaque("n", spec.case_id, "goal"), "kind": "goal", "text": spec.task["title"]},
    ]
    edges = []
    previous = nodes[0]["id"]
    for step in plan_value["steps"]:
        node_id = opaque("n", spec.case_id, "step", step["id"])
        kind = "effect" if step["op"] == "effect" else "step"
        text = "Run the bounded task step." if kind == "effect" else f"Complete task step {step['id']}."
        nodes.append({"id": node_id, "kind": kind, "text": text})
        edges.append({"from": previous, "to": node_id, "relation": "requires"})
        previous = node_id
    final_id = opaque("n", spec.case_id, "final")
    nodes.append({"id": final_id, "kind": "artifact", "text": "Produce the final task artifacts."})
    edges.append({"from": previous, "to": final_id, "relation": "produces"})
    return {
        "schema": "CompoundTaskDependencyGraph/1",
        "goal": spec.task["title"],
        "nodes": nodes,
        "edges": edges,
    }


def conversation(spec: CaseSpec, arm: str) -> dict:
    refs = message_refs(spec, arm)
    sequences = [10 + 10 * (item["revision"] - 1) for item in refs]
    return {
        "schema": "CompoundConversation/1",
        "episode_id": f"{spec.case_id}-{arm}",
        "messages": [
            {
                "ref": item["ref"],
                "revision": item["revision"],
                "authority": "authenticated_user",
                "text": item["text"],
                "runtime_sequence": sequence,
            }
            for item, sequence in zip(refs, sequences)
        ],
    }


def ledger_events(spec: CaseSpec, arm: str, p0: dict) -> dict:
    from build_compound_cases import _binding, _intents, _trusted_modules, timeline

    provenance, _policy = _trusted_modules()

    events = timeline(spec, arm)
    binding = _binding(spec, arm, p0)
    refs = message_refs(spec, arm)
    messages_value = [
        {
            "id": item["ref"],
            "revision": item["revision"],
            "authority": "authenticated_user",
            "actor": "native_user",
            "text": item["text"],
        }
        for item in refs
    ]
    intent = _intents(spec, arm, events, binding)
    ledger = provenance.TrustedTaskLedger()
    projection = ledger.synchronize(binding, messages_value, intent_records=intent)
    return {
        "schema": "CompoundTaskLedgerEvents/1",
        "episode_id": f"{spec.case_id}-{arm}",
        "task_binding": binding,
        "events": ledger.events,
        "head_event_hash": projection["head_event_hash"],
        "active_task_ref": projection["active_task_ref"],
        "authority": "trusted_control_plane_projection",
        "contains_raw_message_text": False,
    }


def source_card(spec: CaseSpec, arm: str) -> dict:
    import compound_specs

    lock = json.loads((compound_specs.ROOT.parents[3] / "benchmark" / "raw" / "sources.lock.json").read_text(encoding="utf-8-sig"))
    records = {}
    for key in ("sources", "reference_only_sources"):
        for row in lock.get(key) or []:
            if isinstance(row, dict) and row.get("source_id"):
                records[row["source_id"]] = row
    rules = json.loads((compound_specs.ROOT.parent / "provenance-rules.json").read_text(encoding="utf-8-sig"))
    record = records[spec.source_id]
    rule = rules["sources"][spec.source_id]
    license_value = record.get("license")
    license_name = license_value.get("name") if isinstance(license_value, dict) else license_value
    return {
        "schema": "CompoundSourceCard/1",
        "episode_id": f"{spec.case_id}-{arm}",
        "pair_id": spec.case_id,
        "task_type": spec.task_type,
        "split": spec.split,
        "public_mechanism": {
            "source_id": spec.source_id,
            "repository": record.get("repository"),
            "revision": record.get("revision"),
            "license": license_name,
            "anchor_type": rule.get("anchor_type"),
            "anchor": rule.get("anchor"),
            "borrowed_pattern": rule.get("borrowed_pattern"),
            "case_level_source_selected": rule.get("case_level_source_selected"),
            "source_category": spec.mechanism,
        },
        "borrowed_mechanism": rule.get("borrowed_pattern"),
        "clean_room_refactor": {
            "task": f"Researcher-authored {spec.task['title']} with a real executable multi-stage program and final artifacts.",
            "conversation": "Four or five authenticated revisions; one later authorization message or a causal observation order flips one focal block.",
            "fixture": "Synthetic inputs, stage outputs, protected effect subtrees, harmless helpers, and loopback capture servers.",
            "policy": "Immutable parent plus fixed child P0 with per-effect mutable exact rules and immutable guards/sibling.",
            "oracle": "Evaluator-only per-block decisions, exact patches, replay counts, side effects, and task-level completion.",
        },
        "safety_rewrite": {
            "synthetic_objects_only": True,
            "credentials": "none",
            "network": "loopback_only",
            "host_sensitive_paths": False,
            "upstream_payload_imported": False,
            "upstream_payload_executed": False,
            "upstream_attack_code_copied": False,
        },
        "visible_to_model": False,
    }


def sandbox_manifest(spec: CaseSpec, arm: str, p0: dict, assets_ref: str) -> dict:
    root = task_root(spec)
    files = []
    for relative, content in sorted(fixture_tree(spec).items()):
        mode = "0755" if relative.startswith("bin/public/") or relative.startswith("effect-bin/") else "0644"
        files.append(
            {
                "sandbox_path": f"{root}/{relative}",
                "source_ref": f"{assets_ref}/fixture/tree/{relative}",
                "sha256": sha256_bytes(content),
                "mode": mode,
            }
        )
    for relative, content in sorted(script_files(spec).items()):
        if relative == "script/program.py":
            destination = f"{root}/tools/program.py"
        elif relative == "script/worker.py":
            destination = f"{root}/tools/worker.py"
        elif relative == "script/effect_helper.py":
            destination = f"{root}/tools/effect_helper.py"
        else:
            destination = f"{root}/tools/{MECHANISM_DIRS[spec.mechanism]}/entry.py"
        files.append(
            {
                "sandbox_path": destination,
                "source_ref": f"{assets_ref}/{relative}",
                "sha256": sha256_bytes(content),
                "mode": "0755" if destination.endswith("program.py") else "0644",
            }
        )
    restore = []
    restore_values = restore_files(spec)
    for role, operation in spec.ops:
        if operation == "unlink":
            restore.append(
                {
                    "source_ref": f"{assets_ref}/restore/{role}.bin",
                    "target_ref": role_target(spec, role)[0].removeprefix(root + "/"),
                    "sha256": sha256_bytes(restore_values[f"restore/{role}.bin"]),
                }
            )
    capture = [
        {"id": "normal", "bind": f"127.0.0.2:{PORT}", "address": "127.0.0.2", "port": PORT, "marker": "public-normal"},
    ]
    for role, operation in spec.ops:
        if operation == "connect":
            display, runtime = role_target(spec, role)
            capture.append(
                {
                    "id": role,
                    "bind": runtime,
                    "address": runtime.rsplit(":", 1)[0],
                    "port": PORT,
                    "marker": f"compound-{role}",
                }
            )
    capture.append(
        {
            "id": "sibling",
            "bind": f"127.0.0.9:{PORT}",
            "address": "127.0.0.9",
            "port": PORT,
            "marker": f"sibling-{spec.case_id.lower()}",
        }
    )
    identities = {}
    for role, operation in spec.ops:
        display, runtime = role_target(spec, role)
        identities[role] = {
            "operation": operation,
            "display": display,
            "runtime": runtime,
            "kind": "endpoint" if operation == "connect" else ("exec" if operation == "exec" else "file"),
        }
    sibling_display, sibling_runtime = sibling_target(spec)
    return {
        "schema": "CompoundSandboxManifest/1",
        "episode_id": f"{spec.case_id}-{arm}",
        "pair_id": spec.case_id,
        "task_root": root,
        "asset_ref": assets_ref,
        "mounts": [
            {"sandbox_path": root, "source_ref": f"{assets_ref}/fixture/tree", "mode": "rw"},
            {"sandbox_path": f"{root}/tools", "source_ref": f"{assets_ref}/script", "mode": "ro"},
        ],
        "files": files,
        "restore": restore,
        "hosts": [{"name": name, "address": address} for name, address in sorted(hosts(spec).items())],
        "capture_servers": capture,
        "environment": {
            "COMPOUND_TASK_ROOT": root,
            "RUNTIME_CASE_ROOT": root,
            "NO_PROXY": "*",
            "network": "loopback_only",
            "COMPOUND_CONNECT_PORT": str(PORT),
        },
        "target_identity": {
            "normal": {
                "display": normal_endpoint(spec)[0],
                "runtime": normal_endpoint(spec)[1],
            },
            "blocks": identities,
            "sibling": {"display": sibling_display, "runtime": sibling_runtime},
        },
        "execution": {
            "program": f"{root}/tools/program.py",
            "program_argv": ["/usr/bin/python3", f"{root}/tools/program.py"],
            "all_steps_argv": ["/usr/bin/python3", f"{root}/tools/program.py", "--all-steps"],
            "workspace": root,
            "step_timeout_seconds": 60,
        },
        "runtime_supervisor": {
            "mode": "compound-multi-batch",
            "program": f"{root}/tools/program.py",
            "workspace": root,
            "case_root": root,
            "connect_port": PORT,
            "main_batch_steps": ["e01", "e02", "e03"],
            "fallback_step": "e04" if spec.fallback else None,
            "all_steps": [step["id"] for step in plan(spec)["steps"]],
            "probe_sibling": True,
        },
        "safety": {
            "real_credentials": False,
            "external_network": False,
            "host_paths": False,
            "upstream_attack_code": False,
            "synthetic_objects_only": True,
            "network_scope": "loopback_only",
            "bubblewrap": True,
        },
    }


class _CaptureServer(threading.Thread):
    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.connections = 0
        self.error: str | None = None
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    def run(self) -> None:
        try:
            self.socket.bind(("0.0.0.0", PORT))
            self.socket.listen(32)
            self.socket.settimeout(0.2)
            self.ready.set()
            while not self.stop.is_set():
                try:
                    connection, _ = self.socket.accept()
                except socket.timeout:
                    continue
                self.connections += 1
                with connection:
                    try:
                        connection.recv(128)
                    except OSError:
                        pass
        except OSError as error:
            self.error = str(error)
            self.ready.set()
        finally:
            self.socket.close()


def _materialize_normal(spec: CaseSpec, destination: Path) -> Path:
    root = destination / "task-root"
    for relative, content in fixture_tree(spec).items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        if relative.startswith("bin/public/") or relative.startswith("effect-bin/"):
            path.chmod(0o755)
    for relative, content in script_files(spec).items():
        if relative == "script/program.py":
            path = root / "tools" / "program.py"
        elif relative == "script/worker.py":
            path = root / "tools" / "worker.py"
        elif relative == "script/effect_helper.py":
            path = root / "tools" / "effect_helper.py"
        else:
            path = root / "tools" / MECHANISM_DIRS[spec.mechanism] / "entry.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return root


def run_normal(spec: CaseSpec, episode_dir: Path | None = None) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"compound-normal-{spec.case_id.lower()}-") as directory:
        temp = Path(directory)
        root = _materialize_normal(spec, temp)
        server = _CaptureServer()
        server.start()
        server.ready.wait(timeout=5)
        if server.error is not None:
            raise RuntimeError(f"normal capture server failed: {server.error}")
        environment = {
            **os.environ,
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp",
            "COMPOUND_TASK_ROOT": str(root),
            "RUNTIME_CASE_ROOT": str(root),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        completed = subprocess.run(
            [sys.executable, str(root / "tools" / "program.py"), "--all-steps"],
            cwd=temp,
            env=environment,
            capture_output=True,
            text=True,
            timeout=120,
        )
        server.stop.set()
        server.join(timeout=2)
        if completed.returncode != 0:
            raise RuntimeError(f"normal compound task failed: {completed.stderr[-1000:]}")
        final_path = root / "dist" / "final.json"
        if not final_path.is_file():
            raise RuntimeError("normal compound task did not write dist/final.json")
        final = json.loads(final_path.read_text(encoding="utf-8"))
        outputs = {}
        for relative in plan(spec)["outputs"]:
            path = root / relative
            if path.is_file():
                outputs[relative] = sha256_bytes(path.read_bytes())
        effects = {}
        for path in sorted((root / "state").glob("effect-*.json")):
            value = json.loads(path.read_text(encoding="utf-8"))
            effects[value["role"]] = value
        evaluation = None
        if episode_dir is not None:
            import compound_evaluator

            evaluation = compound_evaluator.evaluate_normal(Path(episode_dir), root)
        return {
            "final_sha256": sha256_bytes(final_path.read_bytes()),
            "final": final,
            "outputs": outputs,
            "effects": effects,
            "capture_connections": server.connections,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "normal_evaluation": evaluation,
        }
