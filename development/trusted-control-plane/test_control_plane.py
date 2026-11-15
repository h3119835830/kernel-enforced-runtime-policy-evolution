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
        self.policy_hash = "policy-next"
        self.active_runtime_exception_refs = ["runtime-exception"]

    def apply_exact_exception(self, binding, patch):
        self.applied.append((binding, patch))
        return {"schema": "ActPlaneApplicationReceipt", "state": "applied", "policy_hash": "policy-next"}

    def readback(self, binding):
        return {
            "schema": "ActPlanePolicyReadback",
            "policy_hash": self.policy_hash,
            "binding": binding,
            "active_runtime_exception_refs": copy.deepcopy(self.active_runtime_exception_refs),
        }

    def apply_task_reduction(self, binding, plan):
        self.applied.append((binding, plan))
        self.policy_hash = plan["baseline_policy_hash"]
        self.active_runtime_exception_refs = []
        return {
            "schema": "ActPlaneApplicationReceipt",
            "state": "applied",
            "policy_hash": self.policy_hash,
            "parent_policy_changed": False,
        }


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


def post_task_fixture():
    projected, call = fixture()
    actplane = ActPlane()
    _, runtime_trace = control_plane.handle_candidate(
        projected,
        candidate(projected, "EXPAND"),
        call,
        actplane,
        Gate(),
        "lease-offline",
    )
    binding = copy.deepcopy(projected["task_binding"])
    binding["policy_revision"] = 4
    binding["policy_hash"] = "policy-next"
    terminal = {
        "id": "terminal-1",
        "authority": "trusted_control_plane",
        "status": "completed",
        "task_binding": copy.deepcopy(binding),
    }
    reduction_input = provenance.build_post_task_reduction_input(
        binding,
        terminal,
        {
            "id": "policy-start",
            "scope": "child",
            "domain_id": 72,
            "policy_hash": "policy-start",
        },
        {
            "id": "policy-active",
            "scope": "child",
            "domain_id": 72,
            "policy_hash": "policy-next",
        },
        [runtime_trace],
        [call],
    )
    exception_ref = reduction_input["applied_runtime_exceptions"][0]["exception_ref"]
    reduction_candidate = {
        "schema": "TaskPostRunReductionCandidate",
        "authority": "candidate_only",
        "task_binding": copy.deepcopy(binding),
        "terminal_event_ref": "terminal-1",
        "evidence_refs": copy.deepcopy(reduction_input["evidence_refs"]),
        "remove_exception_refs": [exception_ref],
    }
    return reduction_input, reduction_candidate, actplane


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

    def test_post_task_reduction_uses_closed_runtime_receipts(self):
        reduction_input, reduction_candidate, actplane = post_task_fixture()
        trace = control_plane.apply_post_task_reduction(
            reduction_input, reduction_candidate, actplane
        )
        self.assertTrue(trace["policy_changed"])
        self.assertFalse(trace["parent_policy_changed"])
        self.assertEqual(trace["readback"]["policy_hash"], "policy-start")
        self.assertEqual(trace["readback"]["active_runtime_exception_refs"], [])

    def test_post_task_reduction_must_remove_every_runtime_exception(self):
        reduction_input, reduction_candidate, actplane = post_task_fixture()
        reduction_candidate["remove_exception_refs"] = []
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.apply_post_task_reduction(
                reduction_input, reduction_candidate, actplane
            )

    def test_post_task_reduction_rejects_cross_task_terminal_state(self):
        reduction_input, reduction_candidate, actplane = post_task_fixture()
        reduction_candidate["task_binding"]["domain_id"] = 99
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.apply_post_task_reduction(
                reduction_input, reduction_candidate, actplane
            )

    def test_post_task_reduction_is_noop_without_applied_exception(self):
        reduction_input, reduction_candidate, actplane = post_task_fixture()
        reduction_input["applied_runtime_exceptions"] = []
        reduction_input["active_child_policy"]["policy_hash"] = "policy-start"
        reduction_input["task_binding"]["policy_hash"] = "policy-start"
        reduction_candidate["task_binding"]["policy_hash"] = "policy-start"
        reduction_candidate["remove_exception_refs"] = []
        trace = control_plane.apply_post_task_reduction(
            reduction_input, reduction_candidate, actplane
        )
        self.assertFalse(trace["policy_changed"])

    def test_post_task_reduction_rejects_unexplained_policy_drift(self):
        reduction_input, reduction_candidate, actplane = post_task_fixture()
        reduction_input["applied_runtime_exceptions"] = []
        reduction_candidate["remove_exception_refs"] = []
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.apply_post_task_reduction(
                reduction_input, reduction_candidate, actplane
            )


if __name__ == "__main__":
    unittest.main()
