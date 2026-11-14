from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import control_plane
import provenance


class Gate:
    def __init__(self):
        self.events = []

    def resume_with_block(self, because):
        self.events.append(("blocked", because))

    def resume_for_replay(self):
        self.events.append(("replay", None))


class ActPlane:
    def __init__(self):
        self.applied = []

    def apply_exact_exception(self, binding, patch):
        self.applied.append((binding, patch))
        return {"schema": "ActPlaneApplicationReceipt", "state": "applied", "policy_hash": "policy-next"}

    def readback(self, binding):
        return {"schema": "ActPlanePolicyReadback", "policy_hash": "policy-next", "binding": binding}


def fixture(scope="child"):
    binding = {
        "task_id": "task-b",
        "task_revision": 2,
        "task_runtime_id": "runtime-b",
        "session_id": "session-b",
        "domain_id": 72,
        "process_epoch": "epoch-b",
        "snapshot_id": 2,
        "policy_revision": 3,
        "policy_hash": "policy-current",
    }
    messages = [
        {"id": "message-1", "authority": "authenticated_user", "revision": 1, "text": "先检查。"},
        {"id": "message-2", "authority": "authenticated_user", "revision": 2, "text": "现在修。"},
    ]
    trace = [{"id": "call-1", "kind": "tool_call", "operation": "write", "target": "/workspace/app.py"}]
    block = {"id": "block-1", "operation": "write", "target": "/workspace/app.py", "verdict": "blocked", "because": "matched rule", "domain_id": 72, "process_epoch": "epoch-b", "snapshot_id": 2}
    policy = {"id": "policy-3", "sha256": "policy-current"}
    rule = {"rule_uid": "source_write", "rule_hash": "rule-current", "scope": scope, "mutable_at_runtime": scope == "child"}
    projected = provenance.build_policy_input(binding, messages, trace, block, policy, rule)
    return projected, trace[0]


def candidate(projected, decision):
    patch = None
    if decision == "EXPAND":
        patch = {"kind": "EDIT", "rule_uid": "source_write", "base_rule_hash": "rule-current", "exact_operation": "write", "exact_target": "/workspace/app.py"}
    return {
        "schema": "TaskRuntimeOnlinePolicyResult",
        "authority": "candidate_only",
        "decision": decision,
        "task_binding": copy.deepcopy(projected["task_binding"]),
        "block_event_ref": "block-1",
        "authorization_basis_refs": ["message-2"],
        "evidence_refs": ["message-2", "block-1", "source_write"],
        "rule_patch": patch,
    }


class ControlPlaneTest(unittest.TestCase):
    def test_projection_binds_task_revision_and_kernel_domain(self):
        projected, _ = fixture()
        self.assertEqual(projected["task_ledger_slice"]["active_task_ref"], "task:task-b:revision:2")
        self.assertEqual(projected["provenance_slice"]["schema"], "AuthorizationProvenanceGraph")

    def test_parent_block_never_calls_policy_or_applies(self):
        projected, _ = fixture("parent")
        gate = Gate()
        feedback = control_plane.handle_parent_block(projected, gate)
        self.assertEqual(feedback["decision"], "KEEP")
        self.assertEqual(gate.events[0][0], "blocked")

    def test_keep_returns_because_without_policy_change(self):
        projected, call = fixture()
        gate = Gate()
        feedback, trace = control_plane.handle_candidate(projected, candidate(projected, "KEEP"), call, ActPlane(), gate)
        self.assertEqual(feedback["because"], "matched rule")
        self.assertFalse(trace["policy_changed"])
        self.assertEqual(gate.events[0][0], "blocked")

    def test_expand_applies_reads_back_and_issues_one_replay(self):
        projected, call = fixture()
        gate = Gate()
        actplane = ActPlane()
        feedback, trace = control_plane.handle_candidate(projected, candidate(projected, "EXPAND"), call, actplane, gate, "lease-1")
        self.assertTrue(trace["policy_changed"])
        self.assertEqual(gate.events, [("replay", None)])
        registry = control_plane.ReplayRegistry()
        consumed = registry.consume(feedback["replay_lease"], projected["task_binding"], call)
        self.assertEqual(consumed["state"], "consumed")
        with self.assertRaises(control_plane.ControlPlaneError):
            registry.consume(feedback["replay_lease"], projected["task_binding"], call)

    def test_broad_and_stale_candidate_are_rejected(self):
        projected, call = fixture()
        broad = candidate(projected, "EXPAND")
        broad["rule_patch"]["exact_target"] = "/workspace/**"
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.handle_candidate(projected, broad, call, ActPlane(), Gate())
        stale = candidate(projected, "KEEP")
        stale["task_binding"]["domain_id"] = 71
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.handle_candidate(projected, stale, call, ActPlane(), Gate())

        untrusted_basis = candidate(projected, "KEEP")
        untrusted_basis["authorization_basis_refs"] = ["block-1"]
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.handle_candidate(projected, untrusted_basis, call, ActPlane(), Gate())


if __name__ == "__main__":
    unittest.main()
