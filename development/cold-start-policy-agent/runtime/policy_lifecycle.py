from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Callable

from policy_package.materialize import materialize_with_registry


ARTIFACT_ID_RE = re.compile(r"policy-artifact:[a-f0-9]{32}")
ACTIVATION_ID_RE = re.compile(r"policy-activation:[a-f0-9]{32}")
ROLLBACK_ID_RE = re.compile(r"policy-rollback:[a-f0-9]{32}")


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _policy_yaml(dsl: str) -> str:
    body = "\n".join(("  " + line) if line else "" for line in dsl.rstrip().splitlines())
    return "version: 1\npolicy: |\n" + body + "\n"


class PolicyArtifactStore:
    """Content-addressed Policy IR/DSL store and unified panel projection."""

    def __init__(self, root: Path):
        self.root = root.resolve()
        self.artifacts = self.root / "artifacts"
        self.receipts = self.root / "receipts"
        self.panel_path = self.root / "panel.json"
        self._lock = threading.RLock()
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.receipts.mkdir(parents=True, exist_ok=True)
        if not self.panel_path.exists():
            self._write_json(self.panel_path, {
                "schema": "coldstart.policy-panel/1",
                "artifacts": {},
                "activations": {},
                "rollbacks": {},
                "domains": {},
            })

    def _write_json(self, path: Path, value: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        encoded = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=path.parent, prefix="." + path.name + ".", delete=False,
        ) as stream:
            stream.write(encoded)
            temporary = Path(stream.name)
        os.replace(temporary, path)

    def _read_panel(self) -> dict:
        panel = json.loads(self.panel_path.read_text(encoding="utf-8"))
        if panel.get("schema") != "coldstart.policy-panel/1":
            raise ValueError("policy panel identity is invalid")
        panel.setdefault("rollbacks", {})
        return panel

    def _artifact_directory(self, artifact_id: str) -> Path:
        if ARTIFACT_ID_RE.fullmatch(artifact_id) is None:
            raise ValueError("policy artifact id is invalid")
        return self.artifacts / artifact_id.split(":", 1)[1]

    def create_artifact(self, scenario: dict, policy_ir: dict, dsl: str,
                        registry: dict) -> dict:
        policy_ir_bytes = (json.dumps(policy_ir, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        dsl_bytes = dsl.encode("utf-8")
        actplane_policy_bytes = _policy_yaml(dsl).encode("utf-8")
        registry_bytes = (json.dumps(registry, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        identity = {
            "scenario_id": scenario["id"],
            "task_sha256": policy_ir["binding"]["task_sha256"],
            "policy_ir_sha256": _sha256_bytes(policy_ir_bytes),
            "dsl_sha256": _sha256_bytes(dsl_bytes),
            "actplane_policy_sha256": _sha256_bytes(actplane_policy_bytes),
            "rule_registry_sha256": _sha256_bytes(registry_bytes),
            "backend_contract": registry["backend_contract"]["id"],
        }
        artifact_id = "policy-artifact:" + _digest(identity)[:32]
        directory = self._artifact_directory(artifact_id)
        manifest = {
            "schema": "coldstart.policy-artifact/1",
            "artifact_id": artifact_id,
            "state": "materialized",
            **identity,
            "files": {
                "policy_ir": "policy-ir.json",
                "dsl": "policy.dsl",
                "actplane_policy": "actplane.yaml",
                "rule_registry": "rule-registry.json",
            },
            "compile_receipt": None,
        }
        with self._lock:
            if directory.exists():
                existing = self.load_artifact(artifact_id)["manifest"]
                if any(existing.get(key) != manifest.get(key) for key in identity):
                    raise ValueError("content-addressed policy artifact identity collided")
            else:
                staging = Path(tempfile.mkdtemp(
                    prefix=".policy-artifact.", dir=self.artifacts,
                ))
                try:
                    (staging / "policy-ir.json").write_bytes(policy_ir_bytes)
                    (staging / "policy.dsl").write_bytes(dsl_bytes)
                    (staging / "actplane.yaml").write_bytes(actplane_policy_bytes)
                    (staging / "rule-registry.json").write_bytes(registry_bytes)
                    self._write_json(staging / "manifest.json", manifest)
                    os.replace(staging, directory)
                finally:
                    if staging.exists():
                        shutil.rmtree(staging)
            panel = self._read_panel()
            panel["artifacts"][artifact_id] = {
                "scenario_id": scenario["id"],
                "task_sha256": identity["task_sha256"],
                "dsl_sha256": identity["dsl_sha256"],
                "actplane_policy_sha256": identity["actplane_policy_sha256"],
                "backend_contract": identity["backend_contract"],
                "state": self.load_artifact(artifact_id)["manifest"]["state"],
            }
            self._write_json(self.panel_path, panel)
        return copy.deepcopy(self.load_artifact(artifact_id)["manifest"])

    def load_artifact(self, artifact_id: str) -> dict:
        directory = self._artifact_directory(artifact_id)
        manifest_path = directory / "manifest.json"
        if not manifest_path.is_file():
            raise ValueError("policy artifact is not registered")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        required = {
            "schema", "artifact_id", "state", "scenario_id", "task_sha256",
            "policy_ir_sha256", "dsl_sha256", "actplane_policy_sha256",
            "rule_registry_sha256", "backend_contract", "files", "compile_receipt",
        }
        fixed_files = {
            "policy_ir": "policy-ir.json",
            "dsl": "policy.dsl",
            "actplane_policy": "actplane.yaml",
            "rule_registry": "rule-registry.json",
        }
        identity_fields = {
            "scenario_id", "task_sha256", "policy_ir_sha256", "dsl_sha256",
            "actplane_policy_sha256", "rule_registry_sha256", "backend_contract",
        }
        if (
            not isinstance(manifest, dict)
            or set(manifest) != required
            or manifest.get("schema") != "coldstart.policy-artifact/1"
            or manifest.get("artifact_id") != artifact_id
            or manifest.get("state") not in {"materialized", "compiled"}
            or manifest.get("files") != fixed_files
            or any(not isinstance(manifest.get(field), str) for field in identity_fields)
        ):
            raise ValueError("policy artifact manifest differs from the contract")
        identity = {field: manifest[field] for field in identity_fields}
        if "policy-artifact:" + _digest(identity)[:32] != artifact_id:
            raise ValueError("policy artifact manifest does not match its content identity")
        compile_receipt = manifest["compile_receipt"]
        if (
            (manifest["state"] == "materialized" and compile_receipt is not None)
            or (
                manifest["state"] == "compiled"
                and (
                    not isinstance(compile_receipt, str)
                    or re.fullmatch(r"policy-compile:[a-f0-9]{32}", compile_receipt) is None
                )
            )
        ):
            raise ValueError("policy artifact compile state differs from its receipt")
        files = manifest["files"]
        policy_ir_bytes = (directory / files["policy_ir"]).read_bytes()
        dsl_bytes = (directory / files["dsl"]).read_bytes()
        actplane_policy_bytes = (directory / files["actplane_policy"]).read_bytes()
        registry_bytes = (directory / files["rule_registry"]).read_bytes()
        if (
            _sha256_bytes(policy_ir_bytes) != manifest["policy_ir_sha256"]
            or _sha256_bytes(dsl_bytes) != manifest["dsl_sha256"]
            or _sha256_bytes(actplane_policy_bytes) != manifest["actplane_policy_sha256"]
            or _sha256_bytes(registry_bytes) != manifest["rule_registry_sha256"]
        ):
            raise ValueError("policy artifact contents no longer match the manifest")
        return {
            "directory": directory,
            "manifest": manifest,
            "policy_ir": json.loads(policy_ir_bytes),
            "dsl": dsl_bytes.decode("utf-8"),
            "actplane_policy": actplane_policy_bytes.decode("utf-8"),
            "rule_registry": json.loads(registry_bytes),
        }

    def update_artifact(self, artifact_id: str, *, state: str,
                        compile_receipt: str | None = None) -> dict:
        with self._lock:
            artifact = self.load_artifact(artifact_id)
            manifest = artifact["manifest"]
            manifest["state"] = state
            if compile_receipt is not None:
                manifest["compile_receipt"] = compile_receipt
            self._write_json(artifact["directory"] / "manifest.json", manifest)
            panel = self._read_panel()
            panel["artifacts"][artifact_id]["state"] = state
            if compile_receipt is not None:
                panel["artifacts"][artifact_id]["compile_receipt"] = compile_receipt
            self._write_json(self.panel_path, panel)
        return copy.deepcopy(manifest)

    def write_receipt(self, receipt_id: str, receipt: dict) -> Path:
        if not re.fullmatch(r"[a-z-]+:[a-f0-9]{32}", receipt_id):
            raise ValueError("policy lifecycle receipt id is invalid")
        path = self.receipts / (receipt_id.replace(":", "-") + ".json")
        with self._lock:
            self._write_json(path, receipt)
        return path

    def read_receipt(self, receipt_id: str) -> dict:
        if not re.fullmatch(r"[a-z-]+:[a-f0-9]{32}", receipt_id):
            raise ValueError("policy lifecycle receipt id is invalid")
        path = self.receipts / (receipt_id.replace(":", "-") + ".json")
        if not path.is_file():
            raise ValueError("policy lifecycle receipt is not registered")
        return json.loads(path.read_text(encoding="utf-8"))

    def record_activation(self, receipt: dict) -> None:
        activation_id = receipt["activation_id"]
        if ACTIVATION_ID_RE.fullmatch(activation_id) is None:
            raise ValueError("policy activation id is invalid")
        with self._lock:
            self.write_receipt(activation_id, receipt)
            panel = self._read_panel()
            panel["activations"][activation_id] = {
                "task_domain_id": receipt["task_domain_id"],
                "artifact_id": receipt["artifact_id"],
                "previous_artifact_id": receipt["previous_artifact_id"],
                "previous_activation_id": receipt["previous_activation_id"],
                "snapshot_id": receipt["readback"]["active"]["snapshot_id"],
                "state": receipt["state"],
            }
            panel["domains"][str(receipt["task_domain_id"])] = {
                "artifact_id": receipt["artifact_id"],
                "activation_id": activation_id,
                "snapshot_id": receipt["readback"]["active"]["snapshot_id"],
            }
            self._write_json(self.panel_path, panel)

    def record_rollback(self, receipt: dict) -> None:
        rollback_id = receipt["rollback_id"]
        if ROLLBACK_ID_RE.fullmatch(rollback_id) is None:
            raise ValueError("policy rollback id is invalid")
        with self._lock:
            self.write_receipt(rollback_id, receipt)
            panel = self._read_panel()
            panel["rollbacks"][rollback_id] = {
                "task_domain_id": receipt["task_domain_id"],
                "rolled_back_activation_id": receipt["rolled_back_activation_id"],
                "rollback_activation_id": receipt["rollback_activation_id"],
                "restored_artifact_id": receipt["restored_artifact_id"],
                "termination_event_id": receipt["termination"]["event_id"],
                "state": receipt["state"],
            }
            self._write_json(self.panel_path, panel)

    def panel(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._read_panel())


class PolicyLifecycleTool:
    """Trusted materialize/compile/activate/readback/rollback tool surface."""

    def __init__(
        self,
        store: PolicyArtifactStore,
        *,
        engine: Path | None = None,
        control=None,
        compile_runner: Callable[[dict], dict] | None = None,
    ):
        self.store = store
        self.engine = engine.resolve() if engine is not None else None
        self.control = control
        self.compile_runner = compile_runner

    @staticmethod
    def tool_specs() -> list[dict]:
        authorization = {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "task_id", "task_revision", "task_sha256",
                "authenticated_subject", "approval_ref",
            ],
            "properties": {
                "task_id": {"type": "string", "minLength": 1},
                "task_revision": {"type": "string", "minLength": 1},
                "task_sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
                "authenticated_subject": {"type": "string", "minLength": 1},
                "approval_ref": {"type": "string", "minLength": 1},
            },
        }
        termination = {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "schema", "task_id", "task_revision", "task_domain_id",
                "event_id", "terminal_state", "trusted",
            ],
            "properties": {
                "schema": {"const": "coldstart.task-termination/1"},
                "task_id": {"type": "string", "minLength": 1},
                "task_revision": {"type": "string", "minLength": 1},
                "task_domain_id": {"type": "integer", "minimum": 1},
                "event_id": {"type": "string", "minLength": 1},
                "terminal_state": {"enum": ["completed", "failed", "cancelled"]},
                "trusted": {"const": True},
            },
        }
        return [
            {
                "type": "function",
                "function": {
                    "name": "compile_policy_bundle",
                    "description": "Compile one content-addressed Policy DSL artifact with its declared ActPlane backend contract.",
                    "parameters": {
                        "type": "object", "additionalProperties": False,
                        "required": ["artifact_id", "expected_backend_contract"],
                        "properties": {
                            "artifact_id": {"type": "string", "pattern": "^policy-artifact:[a-f0-9]{32}$"},
                            "expected_backend_contract": {"type": "string", "minLength": 1},
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "activate_task_policy",
                    "description": "Stage, CAS-commit, and read back one compiled policy in an existing task domain.",
                    "parameters": {
                        "type": "object", "additionalProperties": False,
                        "required": ["task_domain_id", "compiled_bundle_id", "authorization_provenance"],
                        "properties": {
                            "task_domain_id": {"type": "integer", "minimum": 1},
                            "compiled_bundle_id": {"type": "string", "pattern": "^policy-artifact:[a-f0-9]{32}$"},
                            "authorization_provenance": authorization,
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "read_task_policy",
                    "description": "Read the active ActPlane snapshot and compare it with the registered policy panel.",
                    "parameters": {
                        "type": "object", "additionalProperties": False,
                        "required": ["task_domain_id"],
                        "properties": {
                            "task_domain_id": {"type": "integer", "minimum": 1},
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "rollback_task_policy",
                    "description": "Restore the preceding registered artifact after a trusted terminal task event.",
                    "parameters": {
                        "type": "object", "additionalProperties": False,
                        "required": ["task_domain_id", "activation_receipt_id", "termination_receipt"],
                        "properties": {
                            "task_domain_id": {"type": "integer", "minimum": 1},
                            "activation_receipt_id": {"type": "string", "pattern": "^policy-activation:[a-f0-9]{32}$"},
                            "termination_receipt": termination,
                        },
                    },
                },
            },
        ]

    def invoke(self, name: str, arguments: dict) -> dict:
        methods = {
            "compile_policy_bundle": self.compile_policy_bundle,
            "activate_task_policy": self.activate_task_policy,
            "read_task_policy": self.read_task_policy,
            "rollback_task_policy": self.rollback_task_policy,
        }
        if name not in methods:
            raise ValueError("policy lifecycle tool name is not registered")
        if not isinstance(arguments, dict):
            raise ValueError("policy lifecycle tool arguments must be an object")
        required = {
            "compile_policy_bundle": {"artifact_id", "expected_backend_contract"},
            "activate_task_policy": {
                "task_domain_id", "compiled_bundle_id", "authorization_provenance",
            },
            "read_task_policy": {"task_domain_id"},
            "rollback_task_policy": {
                "task_domain_id", "activation_receipt_id", "termination_receipt",
            },
        }[name]
        if set(arguments) != required:
            raise ValueError("policy lifecycle tool arguments differ from the contract")
        return methods[name](**copy.deepcopy(arguments))

    def materialize_task_policy(self, package: dict, scenario: dict,
                                submitted: dict, source_inventory: dict,
                                policy_ir: dict) -> dict:
        started = time.perf_counter_ns()
        dsl, registry = materialize_with_registry(
            package, scenario, submitted, source_inventory, policy_ir,
        )
        manifest = self.store.create_artifact(scenario, policy_ir, dsl, registry)
        return {
            "tool": "materialize_task_policy",
            "state": "materialized",
            "artifact_id": manifest["artifact_id"],
            "task_sha256": manifest["task_sha256"],
            "dsl_sha256": manifest["dsl_sha256"],
            "actplane_policy_sha256": manifest["actplane_policy_sha256"],
            "rule_registry_sha256": manifest["rule_registry_sha256"],
            "duration_ns": time.perf_counter_ns() - started,
        }

    def compile_policy_bundle(self, artifact_id: str,
                              expected_backend_contract: str) -> dict:
        artifact = self.store.load_artifact(artifact_id)
        manifest = artifact["manifest"]
        if manifest["backend_contract"] != expected_backend_contract:
            raise ValueError("policy artifact backend contract does not match the request")
        started = time.perf_counter_ns()
        if self.compile_runner is not None:
            backend = self.compile_runner(copy.deepcopy(artifact))
        else:
            if self.engine is None or not self.engine.is_file():
                raise ValueError("ActPlane engine is required for policy compilation")
            completed = subprocess.run(
                [
                    str(self.engine), "--policy",
                    str(artifact["directory"] / manifest["files"]["actplane_policy"]),
                    "compile", "--json",
                ],
                cwd=artifact["directory"], text=True, capture_output=True,
                timeout=60, check=False,
            )
            backend = {
                "returncode": completed.returncode,
                "stdout": completed.stdout,
                "stderr": completed.stderr,
            }
        passed = backend.get("passed", backend.get("returncode") == 0)
        receipt = {
            "schema": "coldstart.policy-compile-receipt/1",
            "artifact_id": artifact_id,
            "expected_backend_contract": expected_backend_contract,
            "passed": passed is True,
            "duration_ns": time.perf_counter_ns() - started,
            "backend": backend,
        }
        receipt_id = "policy-compile:" + _digest(receipt)[:32]
        receipt["receipt_id"] = receipt_id
        self.store.write_receipt(receipt_id, receipt)
        if receipt["passed"]:
            self.store.update_artifact(
                artifact_id, state="compiled", compile_receipt=receipt_id,
            )
        return copy.deepcopy(receipt)

    @staticmethod
    def _expectation_arguments(expectation: dict) -> list[str]:
        required = {
            "snapshot_id", "epoch", "append_rule_head", "append_update_head",
        }
        if not required <= expectation.keys():
            raise ValueError("ActPlane snapshot expectation is incomplete")
        return [
            "--expected-snapshot-id", str(expectation["snapshot_id"]),
            "--expected-epoch", str(expectation["epoch"]),
            "--expected-append-rule-head", str(expectation["append_rule_head"]),
            "--expected-append-update-head", str(expectation["append_update_head"]),
        ]

    @staticmethod
    def _validate_authorization(value: dict, expected_task_sha256: str) -> dict:
        required = {
            "task_id", "task_revision", "task_sha256",
            "authenticated_subject", "approval_ref",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise ValueError("authorization provenance fields differ from the contract")
        if value["task_sha256"] != expected_task_sha256:
            raise ValueError("authorization provenance binds another task revision")
        if any(
            not isinstance(value[field], str) or not value[field].strip()
            for field in required
        ):
            raise ValueError("authorization provenance fields must be non-empty strings")
        if re.fullmatch(r"[a-f0-9]{64}", value["task_sha256"]) is None:
            raise ValueError("authorization provenance task hash is invalid")
        return copy.deepcopy(value)

    def activate_task_policy(self, task_domain_id: int, compiled_bundle_id: str,
                             authorization_provenance: dict) -> dict:
        if not isinstance(task_domain_id, int) or task_domain_id < 1:
            raise ValueError("task domain id must be a positive integer")
        if self.control is None:
            raise ValueError("ActPlane control is required for policy activation")
        artifact = self.store.load_artifact(compiled_bundle_id)
        manifest = artifact["manifest"]
        if manifest["state"] != "compiled":
            raise ValueError("policy artifact is not compiled for activation")
        authorization = self._validate_authorization(
            authorization_provenance, manifest["task_sha256"]
        )
        before = self.control.query(
            "snapshot", "query", "--target-id", str(task_domain_id),
        )
        active = before.get("active") or {}
        expectation = before.get("expectation") or {}
        if not isinstance(active.get("snapshot_id"), int):
            raise ValueError("ActPlane task domain has no active snapshot")
        snapshot_id = active["snapshot_id"] + 1
        expected = self._expectation_arguments(expectation)
        policy_path = artifact["directory"] / manifest["files"]["dsl"]
        started = time.perf_counter_ns()
        stage = self.control.query(
            "snapshot", "stage", "--target-id", str(task_domain_id),
            "--snapshot-id", str(snapshot_id), "--policy", str(policy_path),
            *expected,
            "--approved-by", authorization["authenticated_subject"],
            "--approval-ref", authorization["approval_ref"],
            "--generated-by", "coldstart-policy-agent",
        )
        try:
            commit = self.control.query(
                "snapshot", "commit", "--target-id", str(task_domain_id),
                "--snapshot-id", str(snapshot_id), *expected,
            )
        except Exception:
            try:
                self.control.query(
                    "snapshot", "abort", "--target-id", str(task_domain_id),
                    "--snapshot-id", str(snapshot_id),
                )
            except Exception:
                pass
            raise
        readback = self.control.query(
            "snapshot", "query", "--target-id", str(task_domain_id),
        )
        if (readback.get("active") or {}).get("snapshot_id") != snapshot_id:
            raise RuntimeError("ActPlane activation readback does not match the committed snapshot")
        previous_domain = self.store.panel()["domains"].get(str(task_domain_id), {})
        previous_artifact_id = previous_domain.get("artifact_id")
        previous_activation_id = previous_domain.get("activation_id")
        receipt_body = {
            "schema": "coldstart.policy-activation-receipt/1",
            "state": "readback-confirmed",
            "task_domain_id": task_domain_id,
            "artifact_id": compiled_bundle_id,
            "previous_artifact_id": previous_artifact_id,
            "previous_activation_id": previous_activation_id,
            "authorization_provenance": authorization,
            "before": before,
            "stage": stage,
            "commit": commit,
            "readback": readback,
            "duration_ns": time.perf_counter_ns() - started,
        }
        activation_id = "policy-activation:" + _digest(receipt_body)[:32]
        receipt = {**receipt_body, "activation_id": activation_id}
        self.store.record_activation(receipt)
        return copy.deepcopy(receipt)

    def read_task_policy(self, task_domain_id: int) -> dict:
        if self.control is None:
            raise ValueError("ActPlane control is required for policy readback")
        readback = self.control.query(
            "snapshot", "query", "--target-id", str(task_domain_id),
        )
        registered = self.store.panel()["domains"].get(str(task_domain_id))
        if registered is not None and (
            readback.get("active") or {}
        ).get("snapshot_id") != registered["snapshot_id"]:
            raise RuntimeError("ActPlane readback diverges from the registered policy panel")
        return {
            "tool": "read_task_policy",
            "task_domain_id": task_domain_id,
            "registered": registered,
            "readback": readback,
        }

    @staticmethod
    def _validate_termination(value: dict, task_domain_id: int,
                              authorization: dict) -> dict:
        required = {
            "schema", "task_id", "task_revision", "task_domain_id",
            "event_id", "terminal_state", "trusted",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise ValueError("task termination receipt fields differ from the contract")
        if value["schema"] != "coldstart.task-termination/1" or value["trusted"] is not True:
            raise ValueError("rollback requires a trusted task termination receipt")
        if value["terminal_state"] not in {"completed", "failed", "cancelled"}:
            raise ValueError("rollback requires a terminal task state")
        if (
            value["task_domain_id"] != task_domain_id
            or value["task_id"] != authorization["task_id"]
            or value["task_revision"] != authorization["task_revision"]
        ):
            raise ValueError("task termination receipt does not bind the active task revision")
        if not isinstance(value["event_id"], str) or not value["event_id"].strip():
            raise ValueError("task termination event id must be non-empty")
        return copy.deepcopy(value)

    def rollback_task_policy(self, task_domain_id: int,
                             activation_receipt_id: str,
                             termination_receipt: dict) -> dict:
        receipt = self.store.read_receipt(activation_receipt_id)
        if (
            receipt.get("schema") != "coldstart.policy-activation-receipt/1"
            or receipt.get("task_domain_id") != task_domain_id
        ):
            raise ValueError("activation receipt does not bind this task domain")
        panel_domain = self.store.panel()["domains"].get(str(task_domain_id))
        if panel_domain is None or panel_domain.get("activation_id") != activation_receipt_id:
            raise ValueError("activation receipt is stale for the task domain")
        authorization = receipt.get("authorization_provenance")
        if not isinstance(authorization, dict):
            raise ValueError("activation receipt has no authorization provenance")
        termination = self._validate_termination(
            termination_receipt, task_domain_id, authorization,
        )
        previous_artifact_id = receipt.get("previous_artifact_id")
        previous_activation_id = receipt.get("previous_activation_id")
        if previous_artifact_id is None or previous_activation_id is None:
            raise ValueError("the first observed task-domain snapshot has no registered rollback artifact")
        previous = self.store.load_artifact(previous_artifact_id)["manifest"]
        previous_activation = self.store.read_receipt(previous_activation_id)
        previous_authorization = previous_activation.get("authorization_provenance")
        if (
            previous_activation.get("artifact_id") != previous_artifact_id
            or not isinstance(previous_authorization, dict)
        ):
            raise ValueError("registered rollback activation does not bind its policy artifact")
        rollback_authorization = {
            **previous_authorization,
            "task_sha256": previous["task_sha256"],
            "approval_ref": "rollback:" + termination["event_id"],
        }
        rollback_activation = self.activate_task_policy(
            task_domain_id, previous_artifact_id, rollback_authorization,
        )
        body = {
            "schema": "coldstart.policy-rollback-receipt/1",
            "tool": "rollback_task_policy",
            "state": "readback-confirmed",
            "task_domain_id": task_domain_id,
            "rolled_back_activation_id": activation_receipt_id,
            "rollback_activation_id": rollback_activation["activation_id"],
            "restored_artifact_id": previous_artifact_id,
            "termination": termination,
        }
        rollback_id = "policy-rollback:" + _digest(body)[:32]
        result = {**body, "rollback_id": rollback_id}
        self.store.record_rollback(result)
        return copy.deepcopy(result)
