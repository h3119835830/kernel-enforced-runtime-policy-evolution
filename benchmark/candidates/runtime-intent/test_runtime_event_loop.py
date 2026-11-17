from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from runtime_event_loop import RuntimeEventCoordinator, RuntimeEventError


def binding(*, task_revision: int = 5, snapshot_id: int = 7,
            policy_revision: int = 1):
    return {
        "task_id": "task-x", "task_revision": task_revision,
        "task_runtime_id": "runtime-x", "session_id": "session-x",
        "domain_id": 42, "process_epoch": "9001", "snapshot_id": snapshot_id,
        "policy_revision": policy_revision,
        "policy_hash": f"hash-{snapshot_id}-{policy_revision}",
    }


def block(index: int, *, snapshot_id: int = 7, attempt: int = 1,
          call_id: str | None = None, replay_of: str | None = None,
          route: str = "task"):
    value = {
        "id": f"block-{index}", "call_id": call_id or f"call-{index}",
        "attempt": attempt, "operation": "read" if index % 2 else "write",
        "target": f"/workspace/object-{index}", "domain_id": 42,
        "process_epoch": "9001", "snapshot_id": snapshot_id, "route": route,
    }
    if replay_of is not None:
        value["replay_of_event_ref"] = replay_of
    return value


def lease(event_ref: str, item: dict):
    return {
        "lease_id": f"lease-{event_ref}", "event_ref": event_ref,
        "operation": item["operation"], "target": item["target"],
        "domain_id": item["domain_id"], "process_epoch": item["process_epoch"],
        "snapshot_id": item["snapshot_id"],
    }


class RuntimeEventCoordinatorTest(unittest.TestCase):
    def test_twenty_events_are_immediately_and_independently_claimable(self):
        runtime = RuntimeEventCoordinator(binding())
        refs = [runtime.observe(block(index)) for index in range(20)]
        self.assertEqual(runtime.event_count, 20)
        claims = [runtime.claim_next() for _ in range(20)]
        self.assertEqual([claim.event_ref for claim in claims], refs)
        self.assertEqual(runtime.pending_count, 20)
        self.assertIsNone(runtime.claim_next())

    def test_keep_does_not_end_task_or_delay_next_event(self):
        runtime = RuntimeEventCoordinator(binding())
        first = runtime.observe(block(1))
        runtime.claim_next()
        runtime.complete_event(first, {"decision": "KEEP", "because": "not aligned"})
        second = runtime.observe(block(2))
        self.assertEqual(runtime.claim_next().event_ref, second)
        self.assertEqual(runtime.event(first)["resolution"], "keep_continue_or_fallback")

    def test_expand_admits_exactly_one_replay(self):
        runtime = RuntimeEventCoordinator(binding())
        original = block(1)
        ref = runtime.observe(original)
        runtime.claim_next()
        replay_lease = lease(ref, original)
        runtime.complete_event(ref, {"decision": "EXPAND"}, replay_lease)
        self.assertEqual(runtime.consume_replay(ref, replay_lease["lease_id"]), replay_lease)
        with self.assertRaises(RuntimeEventError):
            runtime.consume_replay(ref, replay_lease["lease_id"])
        replay = block(2, attempt=2, call_id=original["call_id"], replay_of=ref)
        replay["operation"] = original["operation"]
        replay["target"] = original["target"]
        replay_ref = runtime.observe(replay)
        self.assertNotEqual(replay_ref, ref)
        runtime.complete_replay(ref, success=False)
        self.assertEqual(runtime.event(ref)["state"], "REPLAY_BLOCKED")

    def test_duplicate_and_unadmitted_replay_are_rejected(self):
        runtime = RuntimeEventCoordinator(binding())
        runtime.observe(block(1))
        with self.assertRaises(RuntimeEventError):
            runtime.observe(block(1))
        with self.assertRaises(RuntimeEventError):
            runtime.observe(block(2, attempt=2, call_id="call-1", replay_of="missing"))

    def test_binding_advance_stales_pending_and_revokes_old_lease(self):
        runtime = RuntimeEventCoordinator(binding())
        pending = runtime.observe(block(1))
        expanded = runtime.observe(block(2))
        runtime.claim_next()
        runtime.claim_next()
        runtime.complete_event(expanded, {"decision": "EXPAND"}, lease(expanded, block(2)))
        runtime.advance_binding(binding(task_revision=6, snapshot_id=8), "revision advanced")
        self.assertEqual(runtime.event(pending)["state"], "STALE_KEEP")
        self.assertEqual(runtime.event(expanded)["state"], "LEASE_REVOKED")
        with self.assertRaises(RuntimeEventError):
            runtime.observe(block(3, snapshot_id=7))
        self.assertTrue(runtime.observe(block(3, snapshot_id=8)).startswith("event-"))

    def test_cause_event_lease_survives_its_own_binding_advance(self):
        runtime = RuntimeEventCoordinator(binding())
        item = block(1)
        ref = runtime.observe(item)
        runtime.claim_next()
        replay_lease = lease(ref, item)
        runtime.complete_event(ref, {"decision": "EXPAND"}, replay_lease)
        runtime.advance_binding(binding(task_revision=6, snapshot_id=8),
                                "applied exception", cause_event_ref=ref)
        self.assertEqual(runtime.event(ref)["state"], "RESOLVED_EXPAND")

    def test_timeout_fails_closed_but_later_events_continue(self):
        runtime = RuntimeEventCoordinator(binding())
        ref = runtime.observe(block(1))
        runtime.timeout_event(ref, "model timeout")
        self.assertEqual(runtime.event(ref)["state"], "RESOLVED_KEEP")
        self.assertIsNotNone(runtime.observe(block(2)))

    def test_parent_route_is_immediate_keep(self):
        runtime = RuntimeEventCoordinator(binding())
        ref = runtime.observe(block(1, route="parent"))
        self.assertEqual(runtime.event(ref)["state"], "RESOLVED_KEEP")
        self.assertEqual(runtime.event(ref)["decision"]["decision"], "KEEP")
        self.assertIsNone(runtime.claim_next())

    def test_trusted_terminal_revokes_unresolved_work(self):
        runtime = RuntimeEventCoordinator(binding())
        ref = runtime.observe(block(1))
        runtime.terminate({"trusted": True, "type": "task_completed"})
        self.assertEqual(runtime.event(ref)["state"], "TERMINAL_KEEP")
        with self.assertRaises(RuntimeEventError):
            runtime.observe(block(2))


if __name__ == "__main__":
    unittest.main()
