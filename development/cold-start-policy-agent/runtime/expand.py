"""Host-side, one-operation policy recovery for a generated cold-start P0."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import tempfile
import threading


class ExpansionDenied(RuntimeError):
    """The host cannot authorize an edit for the blocked operation."""


class ActPlaneControl:
    def __init__(self, engine: Path, directory: Path, environment: dict[str, str], *, config: Path):
        self.engine = engine
        self.directory = directory
        self.environment = environment
        self.config = config

    def __call__(self, *arguments: str) -> str:
        return subprocess.run(
            [str(self.engine), "--policy", str(self.config), "control", *arguments],
            cwd=self.directory, env=self.environment, text=True,
            capture_output=True, check=True, timeout=20,
        ).stdout

    def query(self, *arguments: str) -> dict:
        return json.loads(self(*arguments))


class RuntimeExpansion:
    """Bind host-owned P0 artifacts to the task snapshot installed by the host."""

    def __init__(self, generated: Path, control: ActPlaneControl, *, domain_id: int, snapshot_id: int, kernel_pid: int):
        result = json.loads((generated / "result.json").read_bytes())
        dsl = (generated / "policy.dsl").read_bytes()
        registry_bytes = (generated / "rule-registry.json").read_bytes()
        registry = json.loads(registry_bytes)
        p0_sha = hashlib.sha256(dsl).hexdigest()
        if (
            registry.get("schema") != "coldstart.rule-registry"
            or registry.get("scenario_id") != result.get("scenario_id")
            or registry.get("p0_sha256") != p0_sha
            or result["hashes"].get("dsl_sha256") != p0_sha
            or result["hashes"].get("rule_registry_sha256") != hashlib.sha256(registry_bytes).hexdigest()
        ):
            raise ExpansionDenied("generated P0 and trusted rule registry do not match")
        self.rules = registry["rules"]
        self.task_root = PurePosixPath(registry["task_root"])
        self.control = control
        self.domain_id = domain_id
        self.kernel_pid = kernel_pid
        self.snapshot = self._active_snapshot()
        if not self.snapshot or self.snapshot.get("snapshot_id") != snapshot_id:
            raise ExpansionDenied("the expected generated P0 is not active")
        self.p0_rules = {uid: self.query_rule(uid) for uid, rule in self.rules.items() if rule["mutable_at_runtime"]}
        self.lock = threading.Lock()

    def _active_snapshot(self) -> dict:
        return self.control.query("snapshot", "query", "--target-id", str(self.domain_id))["active"]

    def query_rule(self, uid: str) -> dict:
        return self.control.query(
            "rule", "query", "--target-id", str(self.domain_id),
            "--snapshot-id", str(self.snapshot["snapshot_id"]), "--source-rule-uid", uid,
        )

    def _edit(self, uid: str, current: dict, fragment: str) -> tuple[dict, dict]:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".dsl", dir=self.control.directory,
        ) as patch:
            patch.write(fragment)
            patch.flush()
            receipt = self.control.query(
                "rule", "edit", "--target-id", str(self.domain_id), "--source-rule-uid", uid,
                "--expected-snapshot-id", str(current["snapshot_id"]),
                "--expected-rule-revision", str(current["revision"]),
                "--expected-rule-hash", current["rule_hash"], "--policy", patch.name,
            )
        active = self.query_rule(uid)
        expected = {field: current[field] for field in ("snapshot_id", "revision", "rule_hash")}
        if (
            receipt.get("operation") != "EDIT" or receipt.get("target_id") != self.domain_id
            or receipt.get("source_rule_uid") != uid or receipt.get("active") != active
            or receipt.get("previous") != expected
            or active["snapshot_id"] != current["snapshot_id"]
            or active["source_rule_id"] != current["source_rule_id"]
            or active["state"] != "active" or active["revision"] != current["revision"] + 1
            or active["rule_hash"] == current["rule_hash"]
            or self._active_snapshot() != self.snapshot
        ):
            raise RuntimeError("ActPlane edit and live rule readback do not agree")
        return receipt, active

    @contextmanager
    def expand(self, event: dict, *, approved_operation: str, approved_target: str):
        """Edit for a host-authorized kernel block and restore before the next task step.

        The host schedules only the authorized retry while this context is open.
        It must stop the worker if applying, reading back, or restoring a patch fails.
        """
        with self.lock:
            if (
                event.get("event") != "taint_violation" or event.get("blocked") is not True
                or event.get("domain_id") != self.domain_id or event.get("pid") != self.kernel_pid
                or event.get("policy_snapshot_id") != self.snapshot["snapshot_id"]
                or event.get("policy_epoch") != self.snapshot["epoch"]
                or event.get("policy_digest") != self.snapshot["policy_digest"]
            ):
                raise ExpansionDenied("block does not belong to the bound task and P0 snapshot")
            rule = event.get("rule")
            if not isinstance(rule, dict) or not isinstance(rule.get("name"), str):
                raise ExpansionDenied("block has no kernel rule identity")
            uid = "rule:" + rule["name"]
            registered = self.rules.get(uid)
            if (
                registered is None or registered["scope"] != "child"
                or registered["origin"] != "task-file-permissions" or registered["mutable_at_runtime"] is not True
            ):
                raise ExpansionDenied(f"rule {uid} is protected by the cold-start registry")

            operation = "open" if event.get("op") == "read" else event.get("op")
            if operation not in {"open", "write", "unlink"} or (operation, event.get("target")) != (
                approved_operation, approved_target,
            ):
                raise ExpansionDenied("the block does not match the exact host-authorized step")
            target = PurePosixPath(approved_target)
            if (
                not target.is_absolute() or str(target) != approved_target or ".." in target.parts
                or any(char in approved_target for char in "*?[]\x00\r\n")
                or not target.is_relative_to(self.task_root) or target == self.task_root
            ):
                raise ExpansionDenied("expansion target must be a literal path inside the task root")

            current = self.query_rule(uid)
            if (
                self._active_snapshot() != self.snapshot or current.get("state") != "active"
                or current.get("rule_hash") != self.p0_rules[uid]["rule_hash"]
                or current.get("source_rule_id") != event.get("source_rule_id")
                or current.get("revision") != event.get("rule_revision")
                or not event.get("rule_digest") or current.get("rule_hash") != event["rule_digest"]
            ):
                raise ExpansionDenied("kernel event describes a stale or incomplete rule revision")
            original = registered["dsl"]
            allowed_targets = registered.get("allowed_targets")
            if (registered.get("operation") != operation or not isinstance(allowed_targets, list)
                    or len(allowed_targets) > 5 or approved_target in allowed_targets):
                raise ExpansionDenied("the registered file boundary does not match this blocked operation")
            expanded_targets = sorted([*allowed_targets, approved_target])
            if len(expanded_targets) > 5:
                raise ExpansionDenied("the bounded exact-file rule has no remaining expansion slot")
            prefix = f"  block {operation} file "
            lines = original.splitlines()
            matches = [index for index, line in enumerate(lines) if line.startswith(prefix)]
            if len(matches) != 1:
                raise ExpansionDenied("the registered rule has no unique operation clause")
            base_clause = prefix + json.dumps(str(self.task_root) + "/**", ensure_ascii=False) + " if AGENT"
            expected_clause = base_clause
            if len(allowed_targets) == 1:
                expected_clause += " unless target " + json.dumps(allowed_targets[0], ensure_ascii=False)
            elif len(allowed_targets) > 1:
                expected_clause += " unless target-one-of " + " ".join(
                    json.dumps(target, ensure_ascii=False) for target in allowed_targets
                )
            if lines[matches[0]] != expected_clause:
                raise ExpansionDenied("the registered rule clause does not match its exact-file metadata")
            clause = base_clause
            if len(expanded_targets) == 1:
                clause += " unless target " + json.dumps(expanded_targets[0], ensure_ascii=False)
            else:
                clause += " unless target-one-of " + " ".join(
                    json.dumps(target, ensure_ascii=False) for target in expanded_targets
                )
            lines[matches[0]] = clause
            applied, active = self._edit(uid, current, "\n".join(lines) + "\n")
            evidence = {"apply": applied, "readback": active}
            try:
                yield evidence
            finally:
                rollback, restored = self._edit(uid, active, original)
                if restored["rule_hash"] != current["rule_hash"]:
                    raise RuntimeError("exact expansion did not restore the original rule")
                evidence.update(rollback=rollback, restored=restored)
