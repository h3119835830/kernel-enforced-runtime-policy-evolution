from __future__ import annotations

import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from runtime_event_loop import RuntimeBlockStream, RuntimeStreamError, StreamLimits


def binding(*, task_revision: int = 5, snapshot_id: int = 7, policy_revision: int = 1):
    return {
        "task_id": "task-x",
        "task_revision": task_revision,
        "task_runtime_id": "runtime-x",
        "session_id": "session-x",
        "domain_id": 42,
        "process_epoch": "9001",
        "snapshot_id": snapshot_id,
        "policy_revision": policy_revision,
        "policy_hash": f"hash-{snapshot_id}-{policy_revision}",
    }


def block(index: int, *, snapshot_id: int = 7, attempt: int = 1, call_id: str | None = None, replay_lease_ref: str | None = None):
    return {
        "id": f"block-{index}",
        "call_id": call_id or f"call-{index}",
        "attempt": attempt,
        "replay_lease_ref": replay_lease_ref,
        "operation": "read" if index % 2 else "write",
        "target": f"/workspace/object-{index}",
        "domain_id": 42,
        "process_epoch": "9001",
        "snapshot_id": snapshot_id,
    }


def outcomes(batch, expand_indexes=()):
    values = []
    for index, item in enumerate(batch["items"]):
        expanded = index in expand_indexes
        values.append({
            "block_event_ref": item["block"]["id"],
            "decision": "EXPAND" if expanded else "KEEP",
            "replay_lease": {"id": f"lease-{item['block']['id']}"} if expanded else None,
        })
    return values


class RuntimeBlockStreamTest(unittest.TestCase):
    def test_twenty_blocks_form_multiple_bounded_batches(self):
        stream = RuntimeBlockStream(binding(), limits=StreamLimits(max_batch_size=8))
        sizes = []
        for start, stop in ((0, 8), (8, 16), (16, 20)):
            for index in range(start, stop):
                stream.ingest(block(index), binding())
            stream.barrier("task-phase")
            batch_value = stream.pop_ready()
            sizes.append(len(batch_value["items"]))
            stream.complete_batch(batch_value["id"], outcomes(batch_value))
        self.assertEqual(sizes, [8, 8, 4])
        self.assertEqual(stream.finish()["block_events"], 20)

    def test_unresolved_batch_applies_backpressure(self):
        stream = RuntimeBlockStream(binding(), limits=StreamLimits(max_batch_size=2))
        stream.ingest(block(1), binding())
        stream.ingest(block(2), binding())
        with self.assertRaises(RuntimeStreamError):
            stream.ingest(block(3), binding())
        batch_value = stream.pop_ready()
        stream.complete_batch(batch_value["id"], outcomes(batch_value))
        stream.ingest(block(3), binding())

    def test_replay_block_requires_the_consumed_lease(self):
        stream = RuntimeBlockStream(binding())
        stream.ingest(block(1), binding())
        stream.barrier("first-attempt")
        first = stream.pop_ready()
        result = stream.complete_batch(first["id"], outcomes(first, {0}))
        with self.assertRaises(RuntimeStreamError):
            stream.ingest(block(
                2,
                attempt=2,
                call_id="call-1",
                replay_lease_ref=result["issued_replay_leases"][0],
            ), binding())

    def test_revision_fence_requires_previous_batch_to_close(self):
        stream = RuntimeBlockStream(binding())
        stream.ingest(block(1), binding())
        next_binding = binding(task_revision=6)
        with self.assertRaises(RuntimeStreamError):
            stream.advance_binding(next_binding, reason="authenticated-message")
        batch_value = stream.pop_ready()
        stream.complete_batch(batch_value["id"], outcomes(batch_value))
        stream.advance_binding(next_binding, reason="authenticated-message")
        self.assertEqual(stream.binding["task_revision"], 6)

    def test_policy_snapshot_fence_rejects_stale_blocks(self):
        stream = RuntimeBlockStream(binding())
        next_binding = binding(snapshot_id=8, policy_revision=2)
        stream.advance_binding(next_binding, reason="apply-readback")
        with self.assertRaises(RuntimeStreamError):
            stream.ingest(block(1), binding())
        stream.ingest(block(2, snapshot_id=8), next_binding)

    def test_duplicate_block_and_call_are_rejected(self):
        stream = RuntimeBlockStream(binding())
        stream.ingest(block(1), binding())
        with self.assertRaises(RuntimeStreamError):
            stream.ingest(block(1), binding())
        duplicate_call = block(2, call_id="call-1")
        with self.assertRaises(RuntimeStreamError):
            stream.ingest(duplicate_call, binding())

    def test_mixed_batch_replays_each_expand_exactly_once(self):
        stream = RuntimeBlockStream(binding())
        for index in range(4):
            stream.ingest(block(index), binding())
        stream.barrier("quiescence")
        batch_value = stream.pop_ready()
        result = stream.complete_batch(batch_value["id"], outcomes(batch_value, {0, 2}))
        self.assertEqual(len(result["issued_replay_leases"]), 2)
        for lease_id in result["issued_replay_leases"]:
            stream.consume_replay(lease_id)
            with self.assertRaises(RuntimeStreamError):
                stream.consume_replay(lease_id)
        self.assertEqual(stream.finish()["replays"], 2)

    def test_replay_block_reenters_a_later_policy_batch(self):
        stream = RuntimeBlockStream(binding())
        stream.ingest(block(1), binding())
        stream.barrier("first-attempt")
        first = stream.pop_ready()
        result = stream.complete_batch(first["id"], outcomes(first, {0}))
        stream.consume_replay(result["issued_replay_leases"][0])
        replay_block = block(
            2,
            attempt=2,
            call_id="call-1",
            replay_lease_ref=result["issued_replay_leases"][0],
        )
        stream.ingest(replay_block, binding())
        stream.barrier("replay-blocked-again")
        second = stream.pop_ready()
        self.assertEqual(second["sequence"], 2)
        stream.complete_batch(second["id"], outcomes(second))
        self.assertEqual(stream.finish()["batches"], 2)

    def test_parent_block_is_isolated_and_never_mixed(self):
        stream = RuntimeBlockStream(binding())
        stream.ingest(block(1), binding())
        stream.ingest(block(2), binding(), route="parent")
        first = stream.pop_ready()
        stream.complete_batch(first["id"], outcomes(first))
        second = stream.pop_ready()
        self.assertEqual(first["route"], "policy")
        self.assertEqual(second["route"], "parent")

    def test_finish_rejects_unresolved_batches_and_leases(self):
        stream = RuntimeBlockStream(binding())
        stream.ingest(block(1), binding())
        with self.assertRaises(RuntimeStreamError):
            stream.finish()
        stream.barrier("finish")
        batch_value = stream.pop_ready()
        result = stream.complete_batch(batch_value["id"], outcomes(batch_value, {0}))
        with self.assertRaises(RuntimeStreamError):
            stream.finish()
        stream.consume_replay(result["issued_replay_leases"][0])
        self.assertTrue(stream.finish()["terminal"])


if __name__ == "__main__":
    unittest.main()
