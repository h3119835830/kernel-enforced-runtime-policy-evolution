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
        self.agent.add_user_message("先检查问题。")
        self.call = self.agent.record_tool_call("call-1", "shell", "write", "/workspace/app.py")

    def test_keep_replans_without_replay(self):
        feedback = {
            "schema": "TaskAgentRuntimeFeedback",
            "task_binding": self.agent.binding(),
            "decision": "KEEP",
            "because": "child policy blocked an unrelated write",
            "replay_lease": None,
        }
        called = []
        event = self.agent.handle_feedback(feedback, self.call, called.append)
        self.assertEqual(event["kind"], "replan")
        self.assertFalse(called)

    def test_expand_replays_exact_call_once(self):
        control_binding = {
            **self.agent.binding(),
            "snapshot_id": 3,
            "policy_revision": 4,
            "policy_hash": "policy-next",
        }
        feedback = {
            "schema": "TaskAgentRuntimeFeedback",
            "task_binding": control_binding,
            "decision": "EXPAND",
            "because": "exact child exception applied and read back",
            "replay_lease": {
                "id": "lease-1",
                "state": "issued",
                "task_binding": control_binding,
                "original_call_hash": digest(self.call),
            },
        }
        calls = []
        event = self.agent.handle_feedback(feedback, self.call, lambda value: calls.append(value) or "ok")
        self.assertNotIn("result", event)
        self.assertEqual(event["result_sha256"], digest("ok"))
        self.assertEqual(calls, [self.call])
        with self.assertRaises(TaskAgentError):
            self.agent.handle_feedback(feedback, self.call, lambda value: None)

    def test_cross_task_feedback_is_rejected(self):
        feedback = {
            "schema": "TaskAgentRuntimeFeedback",
            "task_binding": {**self.agent.binding(), "task_id": "task-b"},
            "decision": "KEEP",
            "because": "blocked",
            "replay_lease": None,
        }
        with self.assertRaises(TaskAgentError):
            self.agent.handle_feedback(feedback, self.call, lambda value: None)


if __name__ == "__main__":
    unittest.main()
