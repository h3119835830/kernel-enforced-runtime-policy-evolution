"""Host-side, one-operation policy recovery for a generated cold-start P0."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import tempfile
import threading
import re


class ExpansionDenied(RuntimeError):
    """The host cannot authorize an edit for the blocked operation."""


def _path_matches_boundary(path: str, boundary: str) -> bool:
    if boundary.endswith("/**"):
        root = boundary[:-3].rstrip("/") or "/"
        return path.startswith(root.rstrip("/") + "/")
    return path == boundary


def _exception(targets: list[str], *, max_targets: int) -> str:
    if not targets:
        return ""
    if len(targets) == 1:
        return " unless target " + json.dumps(targets[0], ensure_ascii=False)
    if len(targets) > max_targets:
        raise ExpansionDenied("the bounded exact-target rule has no remaining expansion slot")
    return " unless target-one-of " + " ".join(
        json.dumps(target, ensure_ascii=False) for target in targets
    )


class ActPlaneControl:
    def __init__(self, engine: Path, directory: Path, environment: dict[str, str], *, config: Path):
        self.engine = engine
        self.directory = directory
        self.environment = environment
        self.config = config

    def __call__(self, *arguments: str) -> str:
        completed = subprocess.run(
            [str(self.engine), "--policy", str(self.config), "control", *arguments],
            cwd=self.directory, env=self.environment, text=True,
            capture_output=True, check=False, timeout=20,
        )
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip() or "no diagnostic output"
            raise RuntimeError(f"ActPlane control failed with exit {completed.returncode}: {detail}")
        return completed.stdout

    def query(self, *arguments: str) -> dict:
        return json.loads(self(*arguments))


class RuntimeExpansion:
    """Bind host-owned P0 artifacts to the task snapshot installed by the host."""

    def __init__(
        self,
        generated: Path,
        control: ActPlaneControl,
        *,
        domain_id: int,
        snapshot_id: int,
        kernel_pid: int | None,
        import_receipt_sha256: str | None = None,
    ):
        if import_receipt_sha256 is None:
            result = json.loads((generated / "result.json").read_bytes())
            case = result["scenario_id"]
            expected_dsl = result["hashes"]["dsl_sha256"]
            expected_registry = result["hashes"]["rule_registry_sha256"]
        else:
            receipt_bytes = (generated / "receipt.json").read_bytes()
            if hashlib.sha256(receipt_bytes).hexdigest() != import_receipt_sha256:
                raise ExpansionDenied("import receipt does not match the trusted handoff")
            receipt = json.loads(receipt_bytes)
            if receipt.get("compiled") is not True:
                raise ExpansionDenied("import receipt does not describe a compiled P0")
            case = receipt["case_id"]
            expected_dsl = receipt["artifact_sha256"]["policy.dsl"]
            expected_registry = receipt["artifact_sha256"]["rule-registry.json"]
        dsl = (generated / "policy.dsl").read_bytes()
        registry_bytes = (generated / "rule-registry.json").read_bytes()
        registry = json.loads(registry_bytes)
        p0_sha = hashlib.sha256(dsl).hexdigest()
        if (
            registry.get("schema") != "coldstart.rule-registry"
            or registry.get("scenario_id") != case
            or registry.get("p0_sha256") != p0_sha
            or expected_dsl != p0_sha
            or expected_registry != hashlib.sha256(registry_bytes).hexdigest()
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

    def _event_file_target(self, raw: object) -> str:
        if not isinstance(raw, str) or not raw:
            raise ExpansionDenied("the block has no literal file target")
        if any(char in raw for char in "*?[]\x00\r\n"):
            raise ExpansionDenied("expansion target must be a literal path inside a registered boundary")
        target = PurePosixPath(raw)
        if ".." in target.parts:
            raise ExpansionDenied("expansion target must be a literal path inside a registered boundary")
        if not target.is_absolute():
            target = self.task_root / target
        return str(target)

    def _bound_candidate(self, event: dict) -> tuple[str, dict, str, str]:
        event_operation = "open" if event.get("op") == "read" else event.get("op")
        process_is_bound = (
            self.kernel_pid is None
            or event.get("pid") == self.kernel_pid
            or event.get("session_root") == self.kernel_pid
            or (
                event.get("session_root") is None
                and event_operation == "exec"
                and event.get("ppid") == self.kernel_pid
            )
        )
        if (
            event.get("event") != "taint_violation" or event.get("blocked") is not True
            or event.get("domain_id") != self.domain_id or not process_is_bound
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
            or registered["origin"] not in {
                "task-file-permissions", "task-os-permissions", "task-exec-permissions",
            }
            or registered["mutable_at_runtime"] is not True
        ):
            raise ExpansionDenied(f"rule {uid} is protected by the cold-start registry")

        operation = event_operation
        if operation not in {"open", "write", "unlink", "exec"}:
            raise ExpansionDenied("the block does not match the exact host-authorized step")
        if operation == "exec":
            event_target = event.get("target")
            edit_mode = registered.get("edit_mode", "allowlist")
            if not isinstance(event_target, str):
                raise ExpansionDenied("the block does not match the exact host-authorized step")
            if edit_mode == "allowlist-identities":
                target = PurePosixPath(
                    os.path.realpath(event_target).replace("\\", "/")
                ).name
                if not re.fullmatch(r"[A-Za-z0-9._+-]{1,15}", target):
                    raise ExpansionDenied("the block does not match the exact host-authorized step")
            elif edit_mode == "allowlist":
                parsed = PurePosixPath(event_target)
                if (
                    not parsed.is_absolute() or str(parsed) != event_target
                    or ".." in parsed.parts
                    or any(char in event_target for char in "*?[]\x00\r\n")
                    or not parsed.is_relative_to(self.task_root) or parsed == self.task_root
                ):
                    raise ExpansionDenied("the block does not match the exact host-authorized step")
                target = event_target
            else:
                raise ExpansionDenied("the block does not match the exact host-authorized step")
        else:
            target = self._event_file_target(event.get("target"))
            parsed = PurePosixPath(target)
            boundaries = registered.get("boundary_targets")
            if (
                not parsed.is_absolute() or str(parsed) != target or ".." in parsed.parts
                or any(char in target for char in "*?[]\x00\r\n")
                or not isinstance(boundaries, list)
                or not any(_path_matches_boundary(target, item) for item in boundaries)
            ):
                raise ExpansionDenied(
                    "expansion target must be a literal path inside a registered boundary"
                )
        return uid, registered, operation, target

    def _current_rule_for_event(self, uid: str, event: dict) -> dict:
        current = self.query_rule(uid)
        if (
            self._active_snapshot() != self.snapshot or current.get("state") != "active"
            or current.get("rule_hash") != self.p0_rules[uid]["rule_hash"]
            or current.get("source_rule_id") != event.get("source_rule_id")
            or current.get("revision") != event.get("rule_revision")
            or not event.get("rule_digest") or current.get("rule_hash") != event["rule_digest"]
        ):
            raise ExpansionDenied("kernel event describes a stale or incomplete rule revision")
        return current

    @staticmethod
    def _expanded_rule(registered: dict, operation: str, target: str) -> str:
        original = registered["dsl"]
        if registered.get("operation") != operation:
            raise ExpansionDenied(
                "the registered exact-target boundary does not match this blocked operation"
            )
        allowed_targets = registered.get("allowed_targets")
        target_capacity = registered.get("target_capacity")
        if (
            not isinstance(target_capacity, int) or target_capacity < 1
            or not isinstance(allowed_targets, list) or len(allowed_targets) > target_capacity
            or target in allowed_targets
        ):
            raise ExpansionDenied(
                "the registered exact-target boundary does not match this blocked operation"
            )
        expanded_targets = sorted([*allowed_targets, target])
        if len(expanded_targets) > target_capacity:
            raise ExpansionDenied("the bounded exact-target rule has no remaining expansion slot")
        lines = original.splitlines()
        prefix = f"  block {operation} " + ("" if operation == "exec" else "file ")
        boundaries = ["*"] if operation == "exec" else registered.get("boundary_targets")
        if not isinstance(boundaries, list) or not boundaries:
            raise ExpansionDenied("the registered rule has no exact boundary metadata")
        matches = [index for index, line in enumerate(lines) if line.startswith(prefix)]
        expected_clauses = [
            prefix + json.dumps(boundary, ensure_ascii=False) + " if AGENT"
            + _exception(allowed_targets, max_targets=target_capacity)
            for boundary in boundaries
        ]
        if len(matches) != len(boundaries) or [lines[index] for index in matches] != expected_clauses:
            raise ExpansionDenied("the registered rule clauses do not match exact-boundary metadata")
        expanded_clauses = [
            prefix + json.dumps(boundary, ensure_ascii=False) + " if AGENT"
            + _exception(expanded_targets, max_targets=target_capacity)
            for boundary in boundaries
        ]
        for index, clause in zip(matches, expanded_clauses, strict=True):
            lines[index] = clause
        return "\n".join(lines) + "\n"

    def expansion_request(
        self,
        event: dict,
        *,
        authenticated_task: str,
        task_revision: str,
        tool_call: dict | None = None,
    ) -> dict:
        """Project one trusted block into the cold-start expand-only model view."""
        if not isinstance(authenticated_task, str) or not authenticated_task.strip():
            raise ExpansionDenied("authenticated task is required for dynamic expansion")
        if not isinstance(task_revision, str) or not task_revision.strip():
            raise ExpansionDenied("task revision is required for dynamic expansion")
        if tool_call is not None and not isinstance(tool_call, dict):
            raise ExpansionDenied("tool call context must be structured")
        with self.lock:
            uid, registered, operation, target = self._bound_candidate(event)
            current = self._current_rule_for_event(uid, event)
            self._expanded_rule(registered, operation, target)
            request = {
                "schema": "coldstart.expansion-request/1",
                "mode": "expand_only",
                "authenticated_task": authenticated_task,
                "task_revision": task_revision,
                "task_root": str(self.task_root),
                "exact_block": {
                    "operation": operation,
                    "target": target,
                    "rule_uid": uid,
                    "source_rule_id": event.get("source_rule_id"),
                    "rule_revision": event.get("rule_revision"),
                    "rule_digest": event.get("rule_digest"),
                    "policy_snapshot_id": event.get("policy_snapshot_id"),
                    "policy_epoch": event.get("policy_epoch"),
                    "policy_digest": event.get("policy_digest"),
                },
                "current_rule": {
                    "dsl": registered["dsl"],
                    "operation": operation,
                    "allowed_targets": list(registered["allowed_targets"]),
                    "boundary_targets": list(
                        ["*"] if operation == "exec" else registered["boundary_targets"]
                    ),
                    "edit_mode": registered.get("edit_mode", "allowlist"),
                    "live_rule_hash": current["rule_hash"],
                },
            }
            if tool_call is not None:
                request["tool_call"] = tool_call
            return request

    @contextmanager
    def expand(
        self,
        event: dict,
        *,
        approved_operation: str,
        approved_target: str,
        proposal: dict | None = None,
    ):
        """Edit for a host-authorized kernel block and restore before the next task step.

        The host schedules only the authorized retry while this context is open.
        It must stop the worker if applying, reading back, or restoring a patch fails.
        """
        with self.lock:
            uid, registered, operation, target = self._bound_candidate(event)
            if (operation, target) != (approved_operation, approved_target):
                raise ExpansionDenied("the block does not match the exact host-authorized step")
            current = self._current_rule_for_event(uid, event)
            original = registered["dsl"]
            expanded_dsl = self._expanded_rule(registered, operation, target)
            if proposal is not None:
                expected = {
                    "schema": "coldstart.expansion-proposal/1",
                    "action": "EXPAND",
                    "operation": operation,
                    "target": target,
                    "rule_uid": uid,
                    "dsl": expanded_dsl,
                }
                if proposal != expected:
                    raise ExpansionDenied(
                        "the proposed DSL is not the exact single-target expansion"
                    )
            applied, active = self._edit(uid, current, expanded_dsl)
            evidence = {"apply": applied, "readback": active}
            try:
                yield evidence
            finally:
                rollback, restored = self._edit(uid, active, original)
                if restored["rule_hash"] != current["rule_hash"]:
                    raise RuntimeError("exact expansion did not restore the original rule")
                evidence.update(rollback=rollback, restored=restored)
