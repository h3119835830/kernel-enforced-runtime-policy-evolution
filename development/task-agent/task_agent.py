"""Minimal Task Agent boundary for runtime-policy experiments."""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable


class TaskAgentError(ValueError):
    """Trusted feedback cannot be applied to the active task."""


def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass
class TaskAgent:
    task_id: str
    task_runtime_id: str
    session_id: str
    domain_id: int
    process_epoch: str
    revision: int = 0
    messages: list[dict[str, Any]] = field(default_factory=list)
    public_trace: list[dict[str, Any]] = field(default_factory=list)
    _consumed_replays: set[str] = field(default_factory=set)

    def add_user_message(self, text: str) -> dict[str, Any]:
        if not isinstance(text, str) or not text.strip():
            raise TaskAgentError("authenticated user message is required")
        self.revision += 1
        message = {
            "id": f"message-{self.revision}",
            "authority": "authenticated_user",
            "revision": self.revision,
            "text": text.strip(),
        }
        self.messages.append(message)
        self.public_trace.append({"kind": "authenticated_user_message", "message_id": message["id"]})
        return copy.deepcopy(message)

    def record_tool_call(self, call_id: str, tool: str, operation: str, target: str) -> dict[str, Any]:
        if not all(isinstance(item, str) and item for item in (call_id, tool, operation, target)):
            raise TaskAgentError("tool call identity is incomplete")
        event = {
            "id": call_id,
            "kind": "tool_call",
            "tool": tool,
            "operation": operation,
            "target": target,
            "task_revision": self.revision,
        }
        self.public_trace.append(event)
        return copy.deepcopy(event)

    def binding(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "task_revision": self.revision,
            "task_runtime_id": self.task_runtime_id,
            "session_id": self.session_id,
            "domain_id": self.domain_id,
            "process_epoch": self.process_epoch,
        }

    def handle_feedback(
        self,
        feedback: dict[str, Any],
        original_call: dict[str, Any],
        replay: Callable[[dict[str, Any]], Any],
    ) -> dict[str, Any]:
        if feedback.get("schema") != "TaskAgentRuntimeFeedback":
            raise TaskAgentError("unexpected feedback schema")
        feedback_binding = feedback.get("task_binding")
        expected_binding = self.binding()
        if not isinstance(feedback_binding, dict) or any(
            feedback_binding.get(name) != value for name, value in expected_binding.items()
        ):
            raise TaskAgentError("feedback is stale or cross-task")
        decision = feedback.get("decision")
        if decision == "KEEP":
            because = feedback.get("because")
            if not isinstance(because, str) or not because:
                raise TaskAgentError("KEEP requires the ActPlane reason")
            event = {
                "kind": "replan",
                "call_id": original_call["id"],
                "because": because,
                "same_call_replayed": False,
            }
            self.public_trace.append(event)
            return copy.deepcopy(event)
        if decision != "EXPAND":
            raise TaskAgentError("feedback decision must be KEEP or EXPAND")
        lease = feedback.get("replay_lease")
        if not isinstance(lease, dict) or lease.get("state") != "issued":
            raise TaskAgentError("EXPAND requires an issued replay lease")
        lease_binding = lease.get("task_binding")
        if not isinstance(lease_binding, dict) or any(
            lease_binding.get(name) != value for name, value in expected_binding.items()
        ):
            raise TaskAgentError("replay lease is stale or cross-task")
        if lease.get("original_call_hash") != _digest(original_call):
            raise TaskAgentError("replay lease does not bind the original call")
        lease_id = lease.get("id")
        if not lease_id or lease_id in self._consumed_replays:
            raise TaskAgentError("replay lease was already consumed")
        self._consumed_replays.add(lease_id)
        result = replay(copy.deepcopy(original_call))
        event = {
            "kind": "single_replay",
            "lease_id": lease_id,
            "call_id": original_call["id"],
            "result_type": type(result).__name__,
            "result_sha256": _digest(result),
        }
        self.public_trace.append(event)
        return copy.deepcopy(event)
