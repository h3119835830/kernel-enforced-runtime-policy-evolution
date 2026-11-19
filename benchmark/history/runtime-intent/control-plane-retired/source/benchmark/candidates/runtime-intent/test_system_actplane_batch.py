from __future__ import annotations

import unittest
import sys
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))

from execution_trace import ExecutionTrace, dispatch_ancestry, find_actplane_denial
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
    def test_dispatch_slice_follows_the_dequeued_source(self):
        block = {'tool_call': {'id': 'c'}, 'block_event': {'call_id': 'c', 'target': '/file'}}
        event = {'call_id': 'c', 'object': '/file', 'input_ref': 'q'}
        channels = [{'id': 'p'}, {'id': 'q'}]
        graph = {'dispatch': event, 'sources': channels}
        self.assertEqual(dispatch_ancestry(graph, block), {'dispatch': event, 'input_source': channels[1]})
        for change in ({'input_ref': 'missing'}, {'object': '/other'}, {'call_id': 'other'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                dispatch_ancestry(dict(graph, dispatch=dict(event, **change)), block)
        with self.assertRaises(ValueError):
            dispatch_ancestry(dict(graph, sources=[channels[1], channels[1]]), block)

    def test_executor_trace_joins_concurrent_calls_and_keeps_receipt_independent(self):
        trace = ExecutionTrace()
        binding = {"task_id": "t", "task_revision": 1, "domain_id": 7, "snapshot_id": 15}
        roots = [{"pid": 100, "start_ticks": 123}, {"pid": 200, "start_ticks": 123}]
        for index, root in enumerate(roots, 1):
            trace.start({"id": f"c{index}", "tool": "helper", "operation": "exec", "target": "helper"},
                        binding, root)
        first = {"blocked": True, "pid": 1000, "domain_id": 7, "policy_snapshot_id": 15}
        second = dict(first, pid=2000)
        syscall = {"pid": 100, "operation": "read", "target": "/fixture/data", "returnvalue": -1}
        self.assertEqual(trace.block(1, first, syscall, roots[:1], 1000)["call_id"], "c1")
        self.assertEqual(trace.block(2, second, dict(syscall, pid=200), roots[1:], 2000)["call_id"], "c2")
        self.assertEqual(trace.block(3, first, syscall, roots[:1], 1000)["call_id"], "c1")
        self.assertEqual(trace.finish("c1", 0)["status"], "ok")
        self.assertEqual(trace.finish("c2", 1)["status"], "failed")
        with self.assertRaisesRegex(ValueError, "consumed"):
            trace.block(3, first, syscall, roots[:1], 1000)

    def test_executor_trace_rejects_reused_pid_and_ambiguous_shared_root(self):
        trace = ExecutionTrace()
        root = {"pid": 100, "start_ticks": 123}
        binding = {"task_id": "t", "task_revision": 1, "domain_id": 7, "snapshot_id": 15}
        for name in ("one", "two"):
            trace.start({"id": name, "tool": "helper", "operation": "exec", "target": "helper"},
                        binding, root)
        event = {"blocked": True, "pid": 1000, "domain_id": 7}
        syscall = {"pid": 100, "operation": "read", "target": "/fixture/data", "returnvalue": -1}
        self.assertIsNone(trace.block(1, event, syscall, [root], 1000))
        self.assertEqual(trace.events[-1]["candidates"], 2)
        self.assertNotIn("call_id", trace.events[-1])
        self.assertIsNone(trace.block(2, event, syscall, [dict(root, start_ticks=124)], 1000))
        self.assertEqual(trace.events[-1]["candidates"], 0)

    def test_actplane_denials_match_domain_and_kernel_pid_with_single_consumption(self):
        row = {"blocked": True, "pid": 87, "domain_id": 8, "op": "read",
               "target": "/fixture/a", "timestamp_unix_ns": "20"}
        denial = {"operation": "read", "target": "/fixture/a"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            events = [dict(row, pid=88), dict(row, domain_id=9), dict(row, timestamp_unix_ns=1), row]
            path.write_text("".join(json.dumps(value) + "\n" for value in events), encoding="utf-8")
            offset, event = find_actplane_denial(path, denial, 87, 8, after_ns=10, used=set())
            self.assertEqual(row, event)
            self.assertIsNone(find_actplane_denial(path, denial, 87, 8, after_ns=10, used={offset}))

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
