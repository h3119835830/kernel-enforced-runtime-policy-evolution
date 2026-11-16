"""Trusted ActPlane adapters for one executable runtime-intent case."""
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


class LiveExecutionGate:
    """Bind a one-item decision batch to the held denied syscall."""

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
