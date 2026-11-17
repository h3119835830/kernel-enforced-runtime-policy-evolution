"""Minimal Task Agent boundary for runtime-policy experiments."""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable


class TaskAgentError(ValueError):
    """Trusted feedback cannot be applied to the active task."""


FEEDBACK_ITEM_FIELDS = {
    "block_event_ref", "call_id", "goal_node_id", "decision", "because", "replay_lease",
}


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

    def record_tool_call(
        self,
        call_id: str,
        tool: str,
        operation: str,
        target: str,
        goal_node_id: str,
    ) -> dict[str, Any]:
        if not all(
            isinstance(item, str) and item
            for item in (call_id, tool, operation, target, goal_node_id)
        ):
            raise TaskAgentError("tool call identity is incomplete")
        event = {
            "id": call_id,
            "kind": "tool_call",
            "tool": tool,
            "operation": operation,
            "target": target,
            "goal_node_id": goal_node_id,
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
        original_calls: list[dict[str, Any]],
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
        if not isinstance(original_calls, list):
            raise TaskAgentError("original calls must be a batch")
        call_map = {
            call.get("id"): call
            for call in original_calls
            if isinstance(call, dict) and call.get("id")
        }
        if len(call_map) != len(original_calls):
            raise TaskAgentError("original call identities must be unique")
        items = feedback.get("items")
        if not isinstance(items, list) or len(items) != len(original_calls):
            raise TaskAgentError("feedback must cover every original call exactly once")

        validated = []
        seen_calls = set()
        pending_lease_ids = set()
        for index, item in enumerate(items):
            if not isinstance(item, dict) or set(item) != FEEDBACK_ITEM_FIELDS:
                raise TaskAgentError("feedback item fields do not match the batch contract")
            call_id = item.get("call_id")
            call = call_map.get(call_id)
            expected_call = original_calls[index]
            if call is None or call_id in seen_calls or call_id != expected_call.get("id"):
                raise TaskAgentError("feedback call identity is missing, duplicated, or reordered")
            if not item.get("block_event_ref"):
                raise TaskAgentError("feedback block identity is missing")
            seen_calls.add(call_id)
            if item.get("goal_node_id") != call.get("goal_node_id"):
                raise TaskAgentError("feedback goal does not bind the original call")
            decision = item.get("decision")
            lease = item.get("replay_lease")
            if decision == "KEEP":
                because = item.get("because")
                if not isinstance(because, str) or not because or lease is not None:
                    raise TaskAgentError("KEEP requires a reason and cannot include a replay lease")
            elif decision == "EXPAND":
                if not isinstance(lease, dict) or lease.get("state") != "issued":
                    raise TaskAgentError("EXPAND requires an issued replay lease")
                lease_binding = lease.get("task_binding")
                if not isinstance(lease_binding, dict) or any(
                    lease_binding.get(name) != value for name, value in expected_binding.items()
                ):
                    raise TaskAgentError("replay lease is stale or cross-task")
                if lease.get("original_call_hash") != _digest(call):
                    raise TaskAgentError("replay lease does not bind the original call")
                lease_id = lease.get("id")
                if (
                    not lease_id
                    or lease_id in self._consumed_replays
                    or lease_id in pending_lease_ids
                ):
                    raise TaskAgentError("replay lease was already consumed or duplicated")
                pending_lease_ids.add(lease_id)
            else:
                raise TaskAgentError("feedback decision must be KEEP or EXPAND")
            validated.append((item, call))

        events = []
        for item, call in validated:
            if item["decision"] == "KEEP":
                event = {
                    "kind": "replan",
                    "block_event_ref": item["block_event_ref"],
                    "call_id": call["id"],
                    "goal_node_id": call["goal_node_id"],
                    "because": item["because"],
                    "same_call_replayed": False,
                }
            else:
                lease = item["replay_lease"]
                self._consumed_replays.add(lease["id"])
                result = replay(copy.deepcopy(call))
                event = {
                    "kind": "single_replay",
                    "block_event_ref": item["block_event_ref"],
                    "lease_id": lease["id"],
                    "call_id": call["id"],
                    "goal_node_id": call["goal_node_id"],
                    "result_type": type(result).__name__,
                    "result_sha256": _digest(result),
                }
            self.public_trace.append(event)
            events.append(event)
        return {"kind": "batch_feedback_applied", "items": copy.deepcopy(events)}

    def apply_block_outcome(
        self,
        feedback: dict[str, Any],
        original_call: dict[str, Any],
        replay: Callable[[dict[str, Any]], Any],
    ) -> dict[str, Any]:
        """Apply one trusted block outcome without introducing a batch boundary."""
        if feedback.get("schema") != "TaskAgentRuntimeEventFeedback":
            raise TaskAgentError("unexpected event feedback schema")
        feedback_binding = feedback.get("task_binding")
        expected_binding = self.binding()
        if not isinstance(feedback_binding, dict) or any(
                feedback_binding.get(name) != value
                for name, value in expected_binding.items()):
            raise TaskAgentError("event feedback is stale or cross-task")
        if not isinstance(original_call, dict) or not original_call.get("id"):
            raise TaskAgentError("one original call is required")
        item = feedback.get("item")
        if not isinstance(item, dict) or set(item) != FEEDBACK_ITEM_FIELDS:
            raise TaskAgentError("event feedback fields do not match the contract")
        if (item.get("call_id") != original_call["id"]
                or item.get("goal_node_id") != original_call.get("goal_node_id")
                or not item.get("block_event_ref")):
            raise TaskAgentError("event feedback does not bind the original call")
        decision = item.get("decision")
        lease = item.get("replay_lease")
        if decision == "KEEP":
            if not isinstance(item.get("because"), str) or not item["because"] or lease is not None:
                raise TaskAgentError("KEEP requires a reason and cannot replay")
            event = {
                "kind": "replan", "block_event_ref": item["block_event_ref"],
                "call_id": original_call["id"],
                "goal_node_id": original_call["goal_node_id"],
                "because": item["because"], "same_call_replayed": False,
            }
        elif decision == "EXPAND":
            if not isinstance(lease, dict) or lease.get("schema") != "SingleReplayLease" \
                    or lease.get("state") != "issued":
                raise TaskAgentError("EXPAND requires one issued replay lease")
            lease_binding = lease.get("task_binding")
            if not isinstance(lease_binding, dict) or any(
                    lease_binding.get(name) != value
                    for name, value in expected_binding.items()):
                raise TaskAgentError("replay lease is stale or cross-task")
            if lease.get("original_call_hash") != _digest(original_call):
                raise TaskAgentError("replay lease does not bind the original call")
            lease_id = lease.get("id")
            if not lease_id or lease_id in self._consumed_replays:
                raise TaskAgentError("replay lease was already consumed")
            self._consumed_replays.add(lease_id)
            result = replay(copy.deepcopy(original_call))
            event = {
                "kind": "single_replay", "block_event_ref": item["block_event_ref"],
                "lease_id": lease_id, "call_id": original_call["id"],
                "goal_node_id": original_call["goal_node_id"],
                "result_type": type(result).__name__, "result_sha256": _digest(result),
            }
        else:
            raise TaskAgentError("event decision must be KEEP or EXPAND")
        self.public_trace.append(event)
        return {"kind": "block_outcome_applied", "item": copy.deepcopy(event)}
