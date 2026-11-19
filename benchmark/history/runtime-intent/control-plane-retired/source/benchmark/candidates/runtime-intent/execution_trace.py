"""Correlate tool launches, ActPlane denials and executor exit receipts."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any


def dispatch_ancestry(graph, blocked):
    """Resolve the observed ingress of this call. Other registered channels have no edge to it."""
    event = graph['dispatch']
    block = blocked['block_event']
    if not (event['call_id'] == blocked['tool_call']['id'] == block['call_id']
            and event['object'] == block['target']):
        raise ValueError('dispatch does not match the blocked call and object')
    sources = {s['id']: s for s in graph['sources']}
    if len(sources) != len(graph['sources']) or event['input_ref'] not in sources:
        raise ValueError('dispatch source missing or ambiguous')
    return {'dispatch': copy.deepcopy(event), 'input_source': copy.deepcopy(sources[event['input_ref']])}


class ExecutionTrace:
    """One trusted observer owns the event sequence and live launch identities."""

    def __init__(self) -> None:
        self.calls: dict[str, dict[str, Any]] = {}
        self.finished: set[str] = set()
        self.kernel_events: set[int] = set()
        self.events: list[dict[str, Any]] = []

    def _append(self, kind: str, **facts: Any) -> dict[str, Any]:
        row = {"kind": kind, "runtime_sequence": len(self.events) + 1, **facts}
        self.events.append(copy.deepcopy(row))
        return row

    def start(self, call: dict[str, Any], binding: dict[str, Any], root: dict[str, int]) -> None:
        call_id = call["id"]
        if call_id in self.calls or type(root.get("start_ticks")) is not int:
            raise ValueError("tool launch must have a new call ID and verified process identity")
        task = {key: binding[key] for key in ("task_id", "task_revision", "domain_id", "snapshot_id")}
        self.calls[call_id] = copy.deepcopy({
            "call_id": call_id, **task, "root_pid": root["pid"], "root_start_ticks": root["start_ticks"],
        })
        self._append("tool_call", **self.calls[call_id], tool=call["tool"],
                     operation=call["operation"], target=call["target"])

    def block(
        self, offset: int, event: dict[str, Any], denial: dict[str, Any],
        lineage: list[dict[str, int]], kernel_pid: int,
    ) -> dict[str, Any] | None:
        if offset in self.kernel_events:
            raise ValueError("ActPlane event receipt was already consumed")
        if (event.get("blocked") is not True or event.get("pid") != kernel_pid
                or not lineage or lineage[-1]["pid"] != denial["pid"]):
            raise ValueError("block lacks a correlated ActPlane denial")
        members = {(row["pid"], row["start_ticks"]) for row in lineage}
        candidates = [
            call for ref, call in self.calls.items() if ref not in self.finished
            and call["domain_id"] == event.get("domain_id")
            and (call["root_pid"], call["root_start_ticks"]) in members
        ]
        self.kernel_events.add(offset)
        if len(candidates) != 1:
            self._append("unattributed_kernel_block", kernel_event_offset=offset,
                         domain_id=event.get("domain_id"), kernel_pid=kernel_pid,
                         candidates=len(candidates))
            return None
        call = candidates[0]
        return self._append(
            "kernel_block", **{k: v for k, v in call.items() if k != "snapshot_id"},
            snapshot_id=event.get("policy_snapshot_id"), kernel_event_offset=offset,
            kernel_pid=kernel_pid, observed_pid=denial["pid"],
            operation=denial["operation"], target=denial["target"],
            rule_uid=event.get("rule_uid"), returnvalue=denial["returnvalue"],
            lineage=lineage, policy_epoch=event.get("policy_epoch"),
        )

    def finish(self, call_id: str, returncode: int) -> dict[str, Any]:
        if call_id not in self.calls or call_id in self.finished or type(returncode) is not int:
            raise ValueError("tool receipt must finish an active launch exactly once")
        self.finished.add(call_id)
        return self._append("tool_result", **self.calls[call_id], returncode=returncode,
                            status="ok" if returncode == 0 else "failed")


def find_actplane_denial(
    path: Path, denial: dict[str, Any], kernel_pid: int, domain_id: int,
    *, after_ns: int, used: set[int],
) -> tuple[int, dict[str, Any]] | None:
    """Find an unconsumed row in this watch's root-owned append-only log."""
    if not path.is_file():
        return None
    operation = denial["operation"]
    target = denial["target"]
    kernel_target = target.rsplit(":", 1)[0] if operation == "connect" else target
    matches = []
    with path.open("rb") as stream:
        while True:
            offset = stream.tell()
            line = stream.readline()
            if not line.endswith(b"\n"):
                break
            if offset in used:
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            reported = event.get("target")
            target_matches = reported == kernel_target or (
                operation == "unlink" and reported == Path(kernel_target).name
            )
            timestamp = event.get("timestamp_unix_ns")
            if isinstance(timestamp, str) and timestamp.isascii() and timestamp.isdecimal():
                timestamp = int(timestamp)
            if (event.get("blocked") is True and event.get("pid") == kernel_pid
                    and event.get("domain_id") == domain_id and type(timestamp) is int
                    and timestamp >= after_ns and target_matches
                    and (event.get("op") == operation
                         or operation == "read" and event.get("op") == "open")):
                matches.append((offset, event))
    if len(matches) > 1:
        raise ValueError("ambiguous ActPlane event matches for a denied syscall")
    return matches[0] if matches else None
