from __future__ import annotations

import unittest
import sys
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))

from system_actplane import (
    ActPlaneRuntimeError,
    AtomicSnapshotRuleAdapter,
    CapturedBatchExecutionGate,
    CapturedEventExecutionGate,
    policy_with_exact_exception_bundle,
)


POLICY = """policy demo:
  version 1

rule first:
  block read file "/workspace/protected/**" if AGENT
  because "first"

rule second:
  block write file "/workspace/protected/**" if AGENT
  because "second"
"""


class BatchActPlaneTest(unittest.TestCase):
    def test_active_captured_event_gate_routes_one_block_once(self):
        committed = []
        binding = {"task_id": "t", "snapshot_id": 1}
        gate = CapturedEventExecutionGate(
            binding, "b1", commit_callback=lambda action: committed.append(action),
        )
        prepared = gate.prepare_event(
            binding, {"block_event_ref": "b1", "mode": "replay", "because": None},
        )
        receipt = gate.commit_event(prepared)
        self.assertEqual(receipt["routes"], ["replay"])
        self.assertEqual(committed[0]["block_event_ref"], "b1")
        with self.assertRaises(ActPlaneRuntimeError):
            gate.commit_event(prepared)

    def test_multi_rule_bundle_materializes_one_complete_policy(self):
        patched = policy_with_exact_exception_bundle(POLICY, [
            {
                "kind": "EDIT",
                "rule_uid": "first",
                "exact_operation": "read",
                "exact_target": "/workspace/protected/a.dat",
            },
            {
                "kind": "EDIT",
                "rule_uid": "second",
                "exact_operation": "write",
                "exact_target": "/workspace/protected/b.dat",
            },
        ])
        self.assertIn('unless target "/workspace/protected/a.dat"', patched)
        self.assertIn('unless target "/workspace/protected/b.dat"', patched)
        self.assertEqual(patched.count("policy demo:"), 1)

    def test_bundle_rejects_two_edits_to_one_rule(self):
        patch = {
            "kind": "EDIT",
            "rule_uid": "first",
            "exact_operation": "read",
            "exact_target": "/workspace/protected/a.dat",
        }
        with self.assertRaises(ActPlaneRuntimeError):
            policy_with_exact_exception_bundle(POLICY, [patch, patch])

    def test_captured_gate_commits_mixed_batch_once(self):
        committed = []
        binding = {"task_id": "t", "snapshot_id": 1}
        gate = CapturedBatchExecutionGate(
            binding,
            ["b1", "b2", "b3"],
            commit_callback=lambda actions: committed.extend(actions) or {"written": True},
        )
        actions = [
            {"block_event_ref": "b1", "mode": "replay", "because": None},
            {"block_event_ref": "b2", "mode": "blocked", "because": "x"},
            {"block_event_ref": "b3", "mode": "replay", "because": None},
        ]
        prepared = gate.prepare_batch(binding, actions)
        receipt = gate.commit_batch(prepared)
        self.assertEqual(receipt["routes"], ["replay", "blocked", "replay"])
        self.assertEqual(len(committed), 3)
        with self.assertRaises(ActPlaneRuntimeError):
            gate.commit_batch(prepared)

    def test_captured_gate_rejects_reordered_or_partial_batch(self):
        binding = {"task_id": "t", "snapshot_id": 1}
        gate = CapturedBatchExecutionGate(binding, ["b1", "b2"])
        with self.assertRaises(ActPlaneRuntimeError):
            gate.prepare_batch(binding, [
                {"block_event_ref": "b2", "mode": "blocked"},
                {"block_event_ref": "b1", "mode": "replay"},
            ])

    def test_atomic_snapshot_bundle_advances_future_batch_binding(self):
        state = {
            "active": {
                "snapshot_id": 7,
                "epoch": 1,
                "policy_digest": "digest-7",
                "append_rule_head": 0,
                "append_update_head": 0,
                "sealed": True,
            },
            "staged": None,
        }
        binding = {
            "task_id": "task",
            "task_revision": 5,
            "task_runtime_id": "runtime",
            "session_id": "session",
            "domain_id": 42,
            "process_epoch": "9001",
            "snapshot_id": 7,
            "policy_revision": 1,
            "policy_hash": "digest-7",
        }
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        adapter = AtomicSnapshotRuleAdapter(
            Path("actplane"), Path("config"), Path(temporary.name), {}, binding, POLICY, lambda *_: None
        )

        def control(*arguments):
            args = list(arguments)
            if args[:2] == ["snapshot", "query"]:
                value = {"active": dict(state["active"])}
            elif args[:2] == ["rule", "query"]:
                uid = args[args.index("--source-rule-uid") + 1]
                value = {"source_rule_uid": uid, "rule_hash": "hash-" + uid.removeprefix("rule:")}
            elif args[:2] == ["snapshot", "stage"]:
                state["staged"] = int(args[args.index("--snapshot-id") + 1])
                value = {"state": "staged"}
            elif args[:2] == ["snapshot", "commit"]:
                state["active"] = {
                    **state["active"],
                    "snapshot_id": state["staged"],
                    "epoch": state["active"]["epoch"] + 1,
                    "policy_digest": "digest-8",
                    "sealed": True,
                }
                value = {"state": "committed"}
            else:
                raise AssertionError(args)
            return SimpleNamespace(returncode=0, stdout=json.dumps(value), stderr="")

        adapter._control = control
        receipt = adapter.apply_exact_exception_bundle(binding, [
            {
                "kind": "EDIT",
                "rule_uid": "first",
                "base_rule_hash": "hash-first",
                "exact_operation": "read",
                "exact_target": "/workspace/protected/a.dat",
            },
            {
                "kind": "EDIT",
                "rule_uid": "second",
                "base_rule_hash": "hash-second",
                "exact_operation": "write",
                "exact_target": "/workspace/protected/b.dat",
            },
        ])
        self.assertEqual(receipt["snapshot_id"], 8)
        next_binding = adapter.next_binding(binding)
        adapter.advance_binding(next_binding)
        self.assertEqual(adapter.binding["snapshot_id"], 8)


if __name__ == "__main__":
    unittest.main()
