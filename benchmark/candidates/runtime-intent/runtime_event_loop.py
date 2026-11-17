"""Per-kernel-block runtime authorization coordinator.

Every kernel block is an independent event. The coordinator never waits for
another block and never uses a batch boundary as an authorization boundary.
KEEP lets the task continue or choose a fallback; EXPAND issues one exact
replay lease. Any later block re-enters the same event loop.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import json
from typing import Any


class RuntimeEventError(ValueError):
    """A runtime event violated identity, ordering, or replay invariants."""


BASE_BINDING_FIELDS = (
    "task_id", "task_runtime_id", "session_id", "domain_id", "process_epoch",
)
POLICY_BINDING_FIELDS = (
    "task_revision", "snapshot_id", "policy_revision", "policy_hash",
)
REQUIRED_BLOCK_FIELDS = (
    "id", "call_id", "attempt", "operation", "target", "domain_id",
    "process_epoch", "snapshot_id",
)


def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _require_fields(value: dict[str, Any], fields: tuple[str, ...], label: str) -> None:
    missing = [field for field in fields if field not in value]
    if missing:
        raise RuntimeEventError(f"{label} is missing fields: {', '.join(missing)}")


@dataclass(frozen=True)
class EventClaim:
    event_ref: str
    block_id: str
    claim_index: int


class RuntimeEventCoordinator:
    """Journal and coordinate an unbounded sequence of independent blocks."""

    def __init__(self, binding: dict[str, Any]) -> None:
        _require_fields(binding, BASE_BINDING_FIELDS + POLICY_BINDING_FIELDS, "binding")
        self._binding = copy.deepcopy(binding)
        self._events: dict[str, dict[str, Any]] = {}
        self._block_keys: set[tuple[str, int]] = set()
        self._claims = 0
        self._terminal = False

    @property
    def binding(self) -> dict[str, Any]:
        return copy.deepcopy(self._binding)

    @property
    def event_count(self) -> int:
        return len(self._events)

    @property
    def pending_count(self) -> int:
        return sum(e["state"] in {"QUEUED", "MODEL_PENDING"}
                   for e in self._events.values())

    def records(self) -> list[dict[str, Any]]:
        return [copy.deepcopy(event) for event in self._events.values()]

    def event(self, event_ref: str) -> dict[str, Any]:
        return copy.deepcopy(self._mutable(event_ref))

    def observe(self, block: dict[str, Any]) -> str:
        """Journal one kernel block and make it immediately decidable."""
        if self._terminal:
            raise RuntimeEventError("task is terminal; no new block may be observed")
        _require_fields(block, REQUIRED_BLOCK_FIELDS, "block")
        if block["attempt"] < 1:
            raise RuntimeEventError("block attempt must be positive")
        for field in ("domain_id", "process_epoch", "snapshot_id"):
            if block[field] != self._binding[field]:
                raise RuntimeEventError(f"stale or cross-binding block: {field}")
        key = (block["id"], block["attempt"])
        if key in self._block_keys:
            raise RuntimeEventError("duplicate block id/attempt")

        replay_of = block.get("replay_of_event_ref")
        if block["attempt"] > 1:
            if not replay_of or replay_of not in self._events:
                raise RuntimeEventError("a replay block must cite its originating event")
            origin = self._events[replay_of]
            if origin["state"] != "REPLAY_ADMITTED":
                raise RuntimeEventError("originating event has no consumed replay lease")
            if (block["call_id"] != origin["block"]["call_id"]
                    or block["operation"] != origin["block"]["operation"]
                    or block["target"] != origin["block"]["target"]
                    or block["attempt"] != origin["block"]["attempt"] + 1):
                raise RuntimeEventError("replay block is not the exact next attempt")
        elif replay_of is not None:
            raise RuntimeEventError("first attempts cannot cite replay_of_event_ref")

        event_ref = f"event-{len(self._events) + 1:06d}-{_digest(block)[:12]}"
        route = block.get("route", "task")
        if route not in {"task", "parent"}:
            raise RuntimeEventError("block route must be task or parent")
        parent = route == "parent"
        self._events[event_ref] = {
            "schema": "RuntimeBlockEvent/1",
            "event_ref": event_ref,
            "state": "RESOLVED_KEEP" if parent else "QUEUED",
            "binding": copy.deepcopy(self._binding),
            "block": copy.deepcopy(block),
            "route": route,
            "decision": ({
                "decision": "KEEP",
                "because": block.get("because") or
                "immutable parent-domain denial cannot be expanded by the task",
            } if parent else None),
            "replay_lease": None,
            "replay_consumed": False,
            "resolution": "parent_keep" if parent else None,
        }
        self._block_keys.add(key)
        return event_ref

    def claim_next(self) -> EventClaim | None:
        """Claim one queued event; other events remain independently claimable."""
        for event in self._events.values():
            if event["state"] == "QUEUED":
                event["state"] = "MODEL_PENDING"
                self._claims += 1
                return EventClaim(event["event_ref"], event["block"]["id"], self._claims)
        return None

    def complete_event(self, event_ref: str, decision: dict[str, Any],
                       replay_lease: dict[str, Any] | None = None) -> None:
        event = self._mutable(event_ref)
        if event["state"] != "MODEL_PENDING":
            raise RuntimeEventError("only a claimed event can be completed")
        choice = decision.get("decision")
        if choice == "KEEP":
            if replay_lease is not None:
                raise RuntimeEventError("KEEP cannot issue a replay lease")
            event.update(state="RESOLVED_KEEP", decision=copy.deepcopy(decision),
                         resolution="keep_continue_or_fallback")
            return
        if choice != "EXPAND":
            raise RuntimeEventError("decision must be KEEP or EXPAND")
        if replay_lease is None:
            raise RuntimeEventError("EXPAND requires one exact replay lease")
        required = {"lease_id", "event_ref", "operation", "target", "domain_id",
                    "process_epoch", "snapshot_id"}
        if not required.issubset(replay_lease):
            raise RuntimeEventError("replay lease is incomplete")
        block = event["block"]
        expected = {
            "event_ref": event_ref,
            "operation": block["operation"], "target": block["target"],
            "domain_id": self._binding["domain_id"],
            "process_epoch": self._binding["process_epoch"],
            "snapshot_id": self._binding["snapshot_id"],
        }
        if any(replay_lease[field] != value for field, value in expected.items()):
            raise RuntimeEventError("replay lease is not exact or task-bound")
        event.update(state="RESOLVED_EXPAND", decision=copy.deepcopy(decision),
                     replay_lease=copy.deepcopy(replay_lease),
                     resolution="single_replay_ready")

    def timeout_event(self, event_ref: str, because: str) -> None:
        event = self._mutable(event_ref)
        if event["state"] not in {"QUEUED", "MODEL_PENDING"}:
            raise RuntimeEventError("only an unresolved event can time out")
        event.update(state="RESOLVED_KEEP",
                     decision={"decision": "KEEP", "because": because},
                     resolution="timeout_fail_closed_continue")

    def consume_replay(self, event_ref: str, lease_id: str) -> dict[str, Any]:
        event = self._mutable(event_ref)
        if event["state"] != "RESOLVED_EXPAND":
            raise RuntimeEventError("event has no available replay")
        lease = event["replay_lease"]
        if lease is None or lease["lease_id"] != lease_id:
            raise RuntimeEventError("unknown replay lease")
        if event["replay_consumed"]:
            raise RuntimeEventError("replay lease has already been consumed")
        event.update(replay_consumed=True, state="REPLAY_ADMITTED",
                     resolution="single_replay_consumed")
        return copy.deepcopy(lease)

    def complete_replay(self, event_ref: str, success: bool) -> None:
        event = self._mutable(event_ref)
        if event["state"] != "REPLAY_ADMITTED":
            raise RuntimeEventError("replay has not been admitted")
        event.update(state="REPLAY_SUCCEEDED" if success else "REPLAY_BLOCKED",
                     resolution="replay_succeeded" if success else "replay_blocked_again")

    def advance_binding(self, binding: dict[str, Any], reason: str,
                        cause_event_ref: str | None = None) -> None:
        """Install a new trusted binding and stale every unrelated old event."""
        _require_fields(binding, BASE_BINDING_FIELDS + POLICY_BINDING_FIELDS, "binding")
        if any(binding[field] != self._binding[field] for field in BASE_BINDING_FIELDS):
            raise RuntimeEventError("binding advance cannot change task/process identity")
        if binding == self._binding:
            raise RuntimeEventError("binding advance must change policy identity")
        if cause_event_ref is not None and cause_event_ref not in self._events:
            raise RuntimeEventError("unknown cause event")
        for event in self._events.values():
            if event["event_ref"] == cause_event_ref:
                continue
            if event["state"] in {"QUEUED", "MODEL_PENDING"}:
                event.update(state="STALE_KEEP",
                             decision={"decision": "KEEP", "because": reason},
                             resolution="binding_advanced")
            elif event["state"] == "RESOLVED_EXPAND" and not event["replay_consumed"]:
                event.update(state="LEASE_REVOKED", resolution="binding_advanced")
        self._binding = copy.deepcopy(binding)

    def terminate(self, terminal: dict[str, Any]) -> None:
        """End the task only on an explicit trusted terminal event."""
        if terminal.get("trusted") is not True or terminal.get("type") not in {
                "task_completed", "task_failed", "task_cancelled"}:
            raise RuntimeEventError("terminal event is not trusted or recognized")
        for event in self._events.values():
            if event["state"] in {"QUEUED", "MODEL_PENDING"}:
                event.update(state="TERMINAL_KEEP",
                             decision={"decision": "KEEP",
                                       "because": f"task terminated: {terminal['type']}"},
                             resolution=terminal["type"])
            elif event["state"] == "RESOLVED_EXPAND" and not event["replay_consumed"]:
                event.update(state="LEASE_REVOKED", resolution=terminal["type"])
        self._terminal = True

    def _mutable(self, event_ref: str) -> dict[str, Any]:
        try:
            return self._events[event_ref]
        except KeyError as exc:
            raise RuntimeEventError(f"unknown event: {event_ref}") from exc


# Catch-only compatibility for callers migrating from the former coordinator.
RuntimeStreamError = RuntimeEventError
