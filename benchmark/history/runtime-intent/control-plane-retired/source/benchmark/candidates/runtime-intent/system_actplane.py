"""Trusted ActPlane adapters for executable runtime-intent tasks.

The legacy adapter remains for the frozen single-effect campaign.  Compound
and normal long-running tasks use an atomic snapshot bundle plus a captured
block batch gate; neither abstraction fixes the task to one block.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import time
from typing import Any, Callable


class ActPlaneRuntimeError(RuntimeError):
    """The live control endpoint failed to close an exact policy update."""


def json_digest(value: Any) -> str:
    import hashlib

    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def parse_json_output(text: str) -> dict[str, Any]:
    text = text.strip()
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return value
    except json.JSONDecodeError:
        pass
    for line in reversed(text.splitlines()):
        try:
            value = json.loads(line)
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            continue
    raise ActPlaneRuntimeError("ActPlane control output is not a JSON object")


def run_control(
    binary: Path,
    config: Path,
    cwd: Path,
    environment: dict[str, str],
    *arguments: str,
) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        [str(binary), "--policy", str(config), "control", *map(str, arguments)],
        cwd=cwd,
        env=environment,
        text=True,
        capture_output=True,
        timeout=45,
    )
    if completed.returncode:
        raise ActPlaneRuntimeError(completed.stderr.strip() or completed.stdout.strip())
    return completed


def rule_with_exact_exception(rule_text: str, operation: str, target: str) -> str:
    lines = rule_text.splitlines()
    changed = 0
    result = []
    clause = re.compile(
        rf"^(\s*(?:block|kill|notify)\s+{re.escape(operation)}\s+.*?\s+if\s+.+?)(?:\s+unless\s+target\s+\"[^\"]+\")?\s*$"
    )
    for line in lines:
        match = clause.match(line)
        if match:
            result.append(f'{match.group(1)} unless target "{target}"')
            changed += 1
        else:
            result.append(line)
    if changed != 1:
        raise ActPlaneRuntimeError("mutable rule must contain exactly one matching operation clause")
    return "\n".join(result) + "\n"


def extract_rule(policy_text: str, source_rule_uid: str) -> str:
    name = source_rule_uid.removeprefix("rule:")
    pattern = re.compile(
        rf"(?ms)^rule\s+{re.escape(name)}:\s*\n.*?(?=^rule\s+[^\n]+:\s*$|\Z)"
    )
    match = pattern.search(policy_text)
    if not match:
        raise ActPlaneRuntimeError(f"mutable rule is absent from child P0: {source_rule_uid}")
    return match.group(0).rstrip() + "\n"


def replace_rule(policy_text: str, source_rule_uid: str, replacement: str) -> str:
    """Replace exactly one logical rule while retaining the complete policy."""
    name = source_rule_uid.removeprefix("rule:")
    pattern = re.compile(
        rf"(?ms)^rule\s+{re.escape(name)}:\s*\n.*?(?=^rule\s+[^\n]+:\s*$|\Z)"
    )
    match = pattern.search(policy_text)
    if not match:
        raise ActPlaneRuntimeError(f"mutable rule is absent from child P0: {source_rule_uid}")
    value = replacement.rstrip() + "\n"
    return policy_text[: match.start()] + value + policy_text[match.end() :]


def policy_with_exact_exception_bundle(
    policy_text: str,
    patches: list[dict[str, Any]],
    *,
    runtime_target_map: dict[str, str] | None = None,
) -> str:
    """Materialize a multi-rule exact exception bundle into one snapshot DSL."""
    if not patches:
        raise ActPlaneRuntimeError("an exact exception bundle cannot be empty")
    target_map = dict(runtime_target_map or {})
    result = policy_text
    seen_rules: set[str] = set()
    for patch in patches:
        if patch.get("kind") != "EDIT":
            raise ActPlaneRuntimeError("runtime expansion accepts exact EDIT patches only")
        rule_uid = patch.get("rule_uid")
        operation = patch.get("exact_operation")
        target = patch.get("exact_target")
        if not all(isinstance(item, str) and item for item in (rule_uid, operation, target)):
            raise ActPlaneRuntimeError("exact patch identity is incomplete")
        source_rule_uid = rule_uid if rule_uid.startswith("rule:") else "rule:" + rule_uid
        if source_rule_uid in seen_rules:
            raise ActPlaneRuntimeError("one atomic bundle cannot edit one rule twice")
        seen_rules.add(source_rule_uid)
        base_rule = extract_rule(result, source_rule_uid)
        runtime_target = target_map.get(target, target)
        changed_rule = rule_with_exact_exception(base_rule, operation, runtime_target)
        result = replace_rule(result, source_rule_uid, changed_rule)
    return result


class ExactRuleAdapter:
    """Apply one exact child-rule exception and prove it with readback."""

    def __init__(
        self,
        binary: Path,
        config: Path,
        control_dir: Path,
        environment: dict[str, str],
        binding: dict[str, Any],
        rule: dict[str, Any],
        child_policy_text: str,
        record: Callable[[str, Any], None],
        runtime_target_map: dict[str, str] | None = None,
    ) -> None:
        self.binary = binary
        self.config = config
        self.control_dir = control_dir
        self.environment = environment
        self.binding = binding
        self.rule = rule
        self.child_policy_text = child_policy_text
        self.record = record
        self.runtime_target_map = dict(runtime_target_map or {})
        self.applied_patches: list[dict[str, Any]] = []

    def _control(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return run_control(
            self.binary, self.config, self.control_dir, self.environment, *arguments
        )

    def snapshot(self) -> dict[str, Any]:
        return parse_json_output(
            self._control("snapshot", "query", "--target-id", str(self.binding["domain_id"])).stdout
        )

    def query_rule(self) -> dict[str, Any]:
        return parse_json_output(
            self._control(
                "rule", "query",
                "--target-id", str(self.binding["domain_id"]),
                "--snapshot-id", str(self.binding["snapshot_id"]),
                "--source-rule-uid", self.rule["source_rule_uid"],
            ).stdout
        )

    def apply_exact_exception_bundle(
        self,
        binding: dict[str, Any],
        patches: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if binding != self.binding or len(patches) != 1:
            raise ActPlaneRuntimeError("live adapter accepts one bound exact patch")
        patch = patches[0]
        current = self.query_rule()
        if patch.get("base_rule_hash") != current.get("rule_hash"):
            raise ActPlaneRuntimeError("exact patch uses a stale base rule hash")
        base_rule = extract_rule(self.child_policy_text, current["source_rule_uid"])
        runtime_target = self.runtime_target_map.get(
            patch["exact_target"], patch["exact_target"]
        )
        patched = rule_with_exact_exception(
            base_rule, patch["exact_operation"], runtime_target
        )
        patch_path = self.control_dir / "runtime-exact-patch.dsl"
        patch_path.write_text(patched, encoding="utf-8", newline="\n")
        self.record("runtime-exact-patch", {
            "patch": patch,
            "runtime_target": runtime_target,
            "target_resolved": runtime_target != patch["exact_target"],
            "dsl_sha256": json_digest(patched),
        })
        completed = self._control(
            "rule", "edit",
            "--target-id", str(binding["domain_id"]),
            "--source-rule-uid", current["source_rule_uid"],
            "--expected-snapshot-id", str(binding["snapshot_id"]),
            "--expected-rule-revision", str(current["revision"]),
            "--expected-rule-hash", current["rule_hash"],
            "--policy", str(patch_path),
        )
        self.record("rule-edit-process", {
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        })
        self.applied_patches = [patch]
        snapshot = self.snapshot()
        return {
            "state": "applied",
            "atomic": True,
            "patch_digests": [json_digest(patch)],
            "policy_hash": snapshot["active"]["policy_digest"],
        }

    def apply_exact_exception(
        self, binding: dict[str, Any], patch: dict[str, Any]
    ) -> dict[str, Any]:
        """Active singular API; apply the current event's exact patch."""
        return self.apply_exact_exception_bundle(binding, [patch])
    def readback(self, binding: dict[str, Any]) -> dict[str, Any]:
        if binding != self.binding:
            raise ActPlaneRuntimeError("readback binding changed")
        snapshot = self.snapshot()
        return {
            "policy_hash": snapshot["active"]["policy_digest"],
            "patch_digests": [json_digest(patch) for patch in self.applied_patches],
        }

    def rollback_exact_exception_bundle(
        self,
        binding: dict[str, Any],
        _application_receipt: dict[str, Any],
    ) -> dict[str, Any]:
        if binding != self.binding:
            raise ActPlaneRuntimeError("rollback binding changed")
        current = self.query_rule()
        restore_path = self.control_dir / "runtime-exact-restore.dsl"
        restore_path.write_text(
            extract_rule(self.child_policy_text, current["source_rule_uid"]),
            encoding="utf-8",
            newline="\n",
        )
        completed = self._control(
            "rule", "edit",
            "--target-id", str(binding["domain_id"]),
            "--source-rule-uid", current["source_rule_uid"],
            "--expected-snapshot-id", str(binding["snapshot_id"]),
            "--expected-rule-revision", str(current["revision"]),
            "--expected-rule-hash", current["rule_hash"],
            "--policy", str(restore_path),
        )
        self.record("rule-restore-process", {
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        })
        self.applied_patches = []
        snapshot = self.snapshot()
        return {
            "state": "rolled_back",
            "atomic": True,
            "policy_hash": snapshot["active"]["policy_digest"],
        }

    def rollback_exact_exception(
        self, binding: dict[str, Any], application_receipt: dict[str, Any]
    ) -> dict[str, Any]:
        return self.rollback_exact_exception_bundle(binding, application_receipt)


class AtomicSnapshotRuleAdapter:
    """Apply any bounded multi-rule bundle through snapshot stage/commit CAS.

    One batch may edit several distinct child rules.  The complete child policy
    is staged and activated once, so readers never observe a partly applied
    bundle.  Future batches must use :meth:`next_binding` and therefore bind to
    the new snapshot/revision instead of reusing stale evidence.
    """

    def __init__(
        self,
        binary: Path,
        config: Path,
        control_dir: Path,
        environment: dict[str, str],
        binding: dict[str, Any],
        child_policy_text: str,
        record: Callable[[str, Any], None],
        runtime_target_map: dict[str, str] | None = None,
    ) -> None:
        self.binary = binary
        self.config = config
        self.control_dir = control_dir
        self.environment = environment
        self.binding = dict(binding)
        self.original_policy_text = child_policy_text
        self.active_policy_text = child_policy_text
        self.record = record
        self.runtime_target_map = dict(runtime_target_map or {})
        self.applied_patches: list[dict[str, Any]] = []
        self._rollback_policy_text: str | None = None
        self._last_snapshot: dict[str, Any] | None = None

    def _control(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return run_control(
            self.binary, self.config, self.control_dir, self.environment, *arguments
        )

    def snapshot(self) -> dict[str, Any]:
        return parse_json_output(
            self._control("snapshot", "query", "--target-id", str(self.binding["domain_id"])).stdout
        )

    def query_rule(self, source_rule_uid: str, snapshot_id: int) -> dict[str, Any]:
        return parse_json_output(
            self._control(
                "rule", "query",
                "--target-id", str(self.binding["domain_id"]),
                "--snapshot-id", str(snapshot_id),
                "--source-rule-uid", source_rule_uid,
            ).stdout
        )

    @staticmethod
    def _expectation(snapshot: dict[str, Any]) -> dict[str, int]:
        active = snapshot.get("active")
        if not isinstance(active, dict):
            raise ActPlaneRuntimeError("active snapshot readback is absent")
        fields = ("snapshot_id", "epoch", "append_rule_head", "append_update_head")
        if any(not isinstance(active.get(field), int) for field in fields):
            raise ActPlaneRuntimeError("active snapshot CAS fields are incomplete")
        return {field: active[field] for field in fields}

    def _replace_snapshot(
        self,
        policy_text: str,
        *,
        label: str,
    ) -> dict[str, Any]:
        before = self.snapshot()
        expected = self._expectation(before)
        if expected["snapshot_id"] != self.binding["snapshot_id"]:
            raise ActPlaneRuntimeError("atomic bundle uses a stale policy snapshot")
        next_snapshot_id = expected["snapshot_id"] + 1
        policy_path = self.control_dir / f"runtime-{label}-{next_snapshot_id}.dsl"
        policy_path.write_text(policy_text, encoding="utf-8", newline="\n")
        common = (
            "--target-id", str(self.binding["domain_id"]),
            "--snapshot-id", str(next_snapshot_id),
            "--expected-snapshot-id", str(expected["snapshot_id"]),
            "--expected-epoch", str(expected["epoch"]),
            "--expected-append-rule-head", str(expected["append_rule_head"]),
            "--expected-append-update-head", str(expected["append_update_head"]),
        )
        staged = self._control("snapshot", "stage", *common, "--policy", str(policy_path))
        self.record(f"snapshot-{label}-stage", {
            "returncode": staged.returncode,
            "stdout": staged.stdout,
            "stderr": staged.stderr,
            "snapshot_id": next_snapshot_id,
            "dsl_sha256": json_digest(policy_text),
        })
        try:
            committed = self._control("snapshot", "commit", *common)
        except Exception:
            try:
                self._control(
                    "snapshot", "abort",
                    "--target-id", str(self.binding["domain_id"]),
                    "--snapshot-id", str(next_snapshot_id),
                )
            finally:
                raise
        self.record(f"snapshot-{label}-commit", {
            "returncode": committed.returncode,
            "stdout": committed.stdout,
            "stderr": committed.stderr,
            "snapshot_id": next_snapshot_id,
        })
        after = self.snapshot()
        active = after.get("active") or {}
        if active.get("snapshot_id") != next_snapshot_id or active.get("sealed") is not True:
            raise ActPlaneRuntimeError("snapshot commit readback did not select the staged bundle")
        self._last_snapshot = after
        return after

    def apply_exact_exception_bundle(
        self,
        binding: dict[str, Any],
        patches: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if binding != self.binding:
            raise ActPlaneRuntimeError("atomic bundle binding changed")
        if not 1 <= len(patches) <= 8:
            raise ActPlaneRuntimeError("atomic bundle size is outside the shared contract")
        snapshot = self.snapshot()
        active = snapshot.get("active") or {}
        if (
            active.get("snapshot_id") != binding["snapshot_id"]
            or active.get("epoch") != binding["policy_revision"]
            or active.get("policy_digest") != binding["policy_hash"]
        ):
            raise ActPlaneRuntimeError("atomic bundle binding is stale")
        seen_rules: set[str] = set()
        for patch in patches:
            raw_uid = patch.get("rule_uid")
            source_uid = raw_uid if str(raw_uid).startswith("rule:") else "rule:" + str(raw_uid)
            if source_uid in seen_rules:
                raise ActPlaneRuntimeError("one atomic bundle cannot edit one rule twice")
            seen_rules.add(source_uid)
            current = self.query_rule(source_uid, binding["snapshot_id"])
            if patch.get("base_rule_hash") != current.get("rule_hash"):
                raise ActPlaneRuntimeError("exact patch uses a stale base rule hash")
        patched_policy = policy_with_exact_exception_bundle(
            self.active_policy_text,
            patches,
            runtime_target_map=self.runtime_target_map,
        )
        self._rollback_policy_text = self.active_policy_text
        after = self._replace_snapshot(patched_policy, label="exact-bundle")
        self.active_policy_text = patched_policy
        self.applied_patches = [dict(patch) for patch in patches]
        return {
            "state": "applied",
            "atomic": True,
            "patch_digests": [json_digest(patch) for patch in patches],
            "policy_hash": after["active"]["policy_digest"],
            "snapshot_id": after["active"]["snapshot_id"],
            "policy_revision": after["active"]["epoch"],
        }

    def apply_exact_exception(
        self, binding: dict[str, Any], patch: dict[str, Any]
    ) -> dict[str, Any]:
        return self.apply_exact_exception_bundle(binding, [patch])

    def readback(self, binding: dict[str, Any]) -> dict[str, Any]:
        if binding != self.binding:
            raise ActPlaneRuntimeError("readback binding changed")
        snapshot = self.snapshot()
        return {
            "policy_hash": snapshot["active"]["policy_digest"],
            "snapshot_id": snapshot["active"]["snapshot_id"],
            "policy_revision": snapshot["active"]["epoch"],
            "patch_digests": [json_digest(patch) for patch in self.applied_patches],
        }

    def next_binding(self, binding: dict[str, Any]) -> dict[str, Any]:
        """Return the binding future block batches must carry after readback."""
        readback = self.readback(binding)
        return {
            **binding,
            "snapshot_id": readback["snapshot_id"],
            "policy_revision": readback["policy_revision"],
            "policy_hash": readback["policy_hash"],
        }

    def advance_binding(self, binding: dict[str, Any]) -> None:
        """Accept the verified binding for the next task revision or batch."""
        stable_fields = (
            "task_id", "task_runtime_id", "session_id", "domain_id", "process_epoch"
        )
        if any(binding.get(field) != self.binding.get(field) for field in stable_fields):
            raise ActPlaneRuntimeError("base execution binding cannot change in place")
        if int(binding.get("task_revision", -1)) < int(self.binding.get("task_revision", -1)):
            raise ActPlaneRuntimeError("task revision cannot move backwards")
        snapshot = self.snapshot().get("active") or {}
        expected_policy = {
            "snapshot_id": snapshot.get("snapshot_id"),
            "policy_revision": snapshot.get("epoch"),
            "policy_hash": snapshot.get("policy_digest"),
        }
        if any(binding.get(field) != value for field, value in expected_policy.items()):
            raise ActPlaneRuntimeError("next batch binding does not match policy readback")
        self.binding = dict(binding)
        self.applied_patches = []
        self._rollback_policy_text = None

    def rollback_exact_exception_bundle(
        self,
        binding: dict[str, Any],
        _application_receipt: dict[str, Any],
    ) -> dict[str, Any]:
        if binding != self.binding or self._rollback_policy_text is None:
            raise ActPlaneRuntimeError("rollback binding changed or no bundle is active")
        # The active snapshot has changed since the original binding.  Rebind
        # the CAS operation to the verified current snapshot before replacing
        # it with the pre-bundle policy.
        current = self.snapshot()["active"]
        original_binding = self.binding
        self.binding = {
            **original_binding,
            "snapshot_id": current["snapshot_id"],
            "policy_revision": current["epoch"],
            "policy_hash": current["policy_digest"],
        }
        try:
            restored = self._replace_snapshot(self._rollback_policy_text, label="rollback")
        finally:
            # The control-plane rollback API and its follow-up readback still
            # carry the pre-apply binding.  Keep that API identity while the
            # returned snapshot fields prove the restored active state.
            self.binding = original_binding
        self.active_policy_text = self._rollback_policy_text
        self._rollback_policy_text = None
        self.applied_patches = []
        return {
            "state": "rolled_back",
            "atomic": True,
            "policy_hash": restored["active"]["policy_digest"],
            "snapshot_id": restored["active"]["snapshot_id"],
            "policy_revision": restored["active"]["epoch"],
        }

    def rollback_exact_exception(
        self, binding: dict[str, Any], application_receipt: dict[str, Any]
    ) -> dict[str, Any]:
        return self.rollback_exact_exception_bundle(binding, application_receipt)


class LiveExecutionGate:
    """Bind one event decision to the currently held denied syscall."""

    def __init__(self, trace: Any, binding: dict[str, Any]) -> None:
        self.trace = trace
        self.binding = binding
        self.prepared: dict[str, Any] | None = None
        self.committed = False

    def prepare_batch(
        self, binding: dict[str, Any], actions: list[dict[str, Any]]
    ) -> dict[str, Any]:
        if binding != self.binding or self.trace.held_pid is None or len(actions) != 1:
            raise ActPlaneRuntimeError("execution identity is not held")
        action = actions[0]
        self.prepared = {
            "state": "prepared",
            "atomic": True,
            "mode": action["mode"],
            "block_event_refs": [action["block_event_ref"]],
            "token": f"held-{self.trace.held_pid}-{time.time_ns()}",
        }
        return dict(self.prepared)

    def commit_batch(self, preparation: dict[str, Any]) -> dict[str, Any]:
        if preparation != self.prepared or self.committed or self.trace.held_pid is None:
            raise ActPlaneRuntimeError("execution gate preparation is stale")
        self.committed = True
        release = "deliver-original-eperm"
        if preparation["mode"] == "replay":
            release += "-then-replay-call-once"
        return {
            **preparation,
            "state": "committed",
            "held_pid": self.trace.held_pid,
            "release_effect": release,
            "time_ns": time.time_ns(),
        }

    def prepare_event(self, binding: dict[str, Any], action: dict[str, Any]) -> dict[str, Any]:
        return self.prepare_batch(binding, [action])

    def commit_event(self, preparation: dict[str, Any]) -> dict[str, Any]:
        return self.commit_batch(preparation)


class CapturedBatchExecutionGate:
    """Atomically route a previously captured block batch.

    Blocked syscalls have already returned EPERM; EXPAND means scheduling the
    original call through its one-shot replay lease, not altering a held
    syscall.  This permits arbitrary later batches and concurrent descendants
    without pretending every denied process can remain ptrace-held.
    """

    def __init__(
        self,
        binding: dict[str, Any],
        captured_block_refs: list[str],
        commit_callback: Callable[[list[dict[str, Any]]], Any] | None = None,
    ) -> None:
        if not captured_block_refs or len(set(captured_block_refs)) != len(captured_block_refs):
            raise ActPlaneRuntimeError("captured block identities are empty or duplicated")
        self.binding = dict(binding)
        self.captured_block_refs = list(captured_block_refs)
        self.commit_callback = commit_callback
        self.prepared: dict[str, Any] | None = None
        self.actions: list[dict[str, Any]] | None = None
        self.committed = False

    def prepare_batch(
        self, binding: dict[str, Any], actions: list[dict[str, Any]]
    ) -> dict[str, Any]:
        refs = [item.get("block_event_ref") for item in actions if isinstance(item, dict)]
        if (
            binding != self.binding
            or not 1 <= len(actions) <= 8
            or refs != self.captured_block_refs
            or any(item.get("mode") not in {"blocked", "replay"} for item in actions)
        ):
            raise ActPlaneRuntimeError("captured execution batch does not match its binding")
        self.actions = [dict(item) for item in actions]
        self.prepared = {
            "state": "prepared",
            "atomic": True,
            "block_event_refs": refs,
            "token": "captured-batch-" + json_digest({
                "binding": binding,
                "actions": actions,
                "time_ns": time.time_ns(),
            })[:24],
        }
        return dict(self.prepared)

    def commit_batch(self, preparation: dict[str, Any]) -> dict[str, Any]:
        if preparation != self.prepared or self.committed or self.actions is None:
            raise ActPlaneRuntimeError("captured execution batch preparation is stale")
        callback_result = None
        if self.commit_callback is not None:
            callback_result = self.commit_callback([dict(item) for item in self.actions])
        self.committed = True
        return {
            **preparation,
            "state": "committed",
            "release_effect": "deliver-eperm-and-route-each-call",
            "routes": [item["mode"] for item in self.actions],
            "callback_result": callback_result,
            "time_ns": time.time_ns(),
        }


class CapturedEventExecutionGate(CapturedBatchExecutionGate):
    """Route one already-returned EPERM event without a collection window."""

    def __init__(self, binding: dict[str, Any], captured_block_ref: str,
                 commit_callback: Callable[[dict[str, Any]], Any] | None = None) -> None:
        callback = None
        if commit_callback is not None:
            callback = lambda actions: commit_callback(dict(actions[0]))
        super().__init__(binding, [captured_block_ref], callback)

    def prepare_event(self, binding: dict[str, Any], action: dict[str, Any]) -> dict[str, Any]:
        return self.prepare_batch(binding, [action])

    def commit_event(self, preparation: dict[str, Any]) -> dict[str, Any]:
        return self.commit_batch(preparation)
