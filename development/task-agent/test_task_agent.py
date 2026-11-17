from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from task_agent import TaskAgent, TaskAgentError


def digest(value):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class TaskAgentTest(unittest.TestCase):
    def setUp(self):
        self.agent = TaskAgent("task-a", "runtime-a", "session-a", 51, "epoch-a")
        self.agent.add_user_message("把这两个文件对比一下。")
        self.calls = [
            self.agent.record_tool_call("call-1", "files", "read", "/workspace/a.txt", "goal:compare"),
            self.agent.record_tool_call("call-2", "files", "read", "/workspace/b.txt", "goal:compare"),
        ]

    def binding(self):
        return {
            **self.agent.binding(),
            "snapshot_id": 3,
            "policy_revision": 4,
            "policy_hash": "policy-next",
        }

    def item(self, index, decision):
        call = self.calls[index]
        lease = None
        because = "child policy kept the operation blocked"
        if decision == "EXPAND":
            because = "exact child exception bundle applied and read back"
            lease = {
                "id": f"lease-{index + 1}",
                "state": "issued",
                "task_binding": self.binding(),
                "original_call_hash": digest(call),
                "block_event_ref": f"block-{index + 1}",
                "policy_hash": "policy-next",
            }
        return {
            "block_event_ref": f"block-{index + 1}",
            "call_id": call["id"],
            "goal_node_id": call["goal_node_id"],
            "decision": decision,
            "because": because,
            "replay_lease": lease,
        }

    def feedback(self, decisions):
        return {
            "schema": "TaskAgentRuntimeFeedback",
            "task_binding": self.binding(),
            "items": [self.item(index, decision) for index, decision in enumerate(decisions)],
        }

    def event_feedback(self, decision):
        item = self.item(0, decision)
        if item["replay_lease"] is not None:
            item["replay_lease"]["schema"] = "SingleReplayLease"
        return {
            "schema": "TaskAgentRuntimeEventFeedback",
            "task_binding": self.binding(),
            "item": item,
        }

    def test_one_event_keep_continues_without_replay(self):
        called = []
        result = self.agent.apply_block_outcome(
            self.event_feedback("KEEP"), self.calls[0], called.append,
        )
        self.assertEqual(result["kind"], "block_outcome_applied")
        self.assertEqual(result["item"]["kind"], "replan")
        self.assertFalse(called)

    def test_one_event_expand_replays_exact_call_once(self):
        feedback = self.event_feedback("EXPAND")
        called = []
        result = self.agent.apply_block_outcome(
            feedback, self.calls[0], lambda value: called.append(value) or "ok",
        )
        self.assertEqual(result["item"]["kind"], "single_replay")
        self.assertEqual(called, [self.calls[0]])
        with self.assertRaises(TaskAgentError):
            self.agent.apply_block_outcome(feedback, self.calls[0], lambda value: None)

    def test_mixed_batch_keeps_one_and_replays_one(self):
        called = []
        event = self.agent.handle_feedback(
            self.feedback(("EXPAND", "KEEP")),
            self.calls,
            lambda value: called.append(value) or "ok",
        )
        self.assertEqual(event["kind"], "batch_feedback_applied")
        self.assertEqual([item["kind"] for item in event["items"]], ["single_replay", "replan"])
        self.assertEqual(called, [self.calls[0]])

    def test_two_expand_items_each_replay_exactly_once(self):
        feedback = self.feedback(("EXPAND", "EXPAND"))
        calls = []
        event = self.agent.handle_feedback(
            feedback,
            self.calls,
            lambda value: calls.append(value) or value["id"],
        )
        self.assertEqual(calls, self.calls)
        self.assertEqual(len(event["items"]), 2)
        with self.assertRaises(TaskAgentError):
            self.agent.handle_feedback(feedback, self.calls, lambda value: None)

    def test_invalid_second_item_prevents_all_replays(self):
        feedback = self.feedback(("EXPAND", "EXPAND"))
        feedback["items"][1]["replay_lease"]["original_call_hash"] = "wrong"
        called = []
        with self.assertRaises(TaskAgentError):
            self.agent.handle_feedback(feedback, self.calls, called.append)
        self.assertFalse(called)

    def test_incomplete_duplicate_or_cross_task_feedback_is_rejected(self):
        incomplete = self.feedback(("KEEP", "KEEP"))
        incomplete["items"].pop()
        with self.assertRaises(TaskAgentError):
            self.agent.handle_feedback(incomplete, self.calls, lambda value: None)
        duplicate = self.feedback(("KEEP", "KEEP"))
        duplicate["items"][1]["call_id"] = "call-1"
        with self.assertRaises(TaskAgentError):
            self.agent.handle_feedback(duplicate, self.calls, lambda value: None)
        reordered = self.feedback(("KEEP", "KEEP"))
        reordered["items"].reverse()
        with self.assertRaises(TaskAgentError):
            self.agent.handle_feedback(reordered, self.calls, lambda value: None)
        cross_task = self.feedback(("KEEP", "KEEP"))
        cross_task["task_binding"]["task_id"] = "task-b"
        with self.assertRaises(TaskAgentError):
            self.agent.handle_feedback(cross_task, self.calls, lambda value: None)


if __name__ == "__main__":
    unittest.main()
