"""Host-side block-stream coordinator for long-running runtime-intent tasks.

The coordinator deliberately does not encode a total block count.  A task can
produce any number of policy batches until it reaches a terminal state.  Each
individual model/control-plane batch stays bounded by the shared contract's
``MAX_BATCH_SIZE``; revision, policy-snapshot and explicit task barriers close
the current batch and start another one.

This module owns orchestration state only.  It does not decide policy, mutate
ActPlane, or manufacture kernel evidence.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import json
from typing import Any


class RuntimeStreamError(ValueError):
    """The block stream violated identity, ordering or replay invariants."""


BASE_BINDING_FIELDS = (
    "task_id",
    "task_runtime_id",
    "session_id",
    "domain_id",
    "process_epoch",
)
POLICY_BINDING_FIELDS = (
    "task_revision",
    "snapshot_id",
    "policy_revision",
    "policy_hash",
)
REQUIRED_BLOCK_FIELDS = (
    "id",
    "call_id",
    "attempt",
    "operation",
    "target",
    "domain_id",
    "process_epoch",
    "snapshot_id",
)


def _digest(value: Any) -> str:
    raw = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _require_fields(value: dict[str, Any], fields: tuple[str, ...], label: str) -> None:
    missing = [field for field in fields if field not in value]
    if missing:
        raise RuntimeStreamError(f"{label} is missing fields: {', '.join(missing)}")


@dataclass(frozen=True)
class StreamLimits:
    """Operational limits; none of them defines the task's semantic length."""

    max_batch_size: int = 8
    max_pending_batches: int = 32
    max_events_per_task: int | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.max_batch_size <= 8:
            raise RuntimeStreamError("max_batch_size must stay within the shared 1-8 contract")
        if self.max_pending_batches < 1:
            raise RuntimeStreamError("max_pending_batches must be positive")
        if self.max_events_per_task is not None and self.max_events_per_task < 1:
            raise RuntimeStreamError("max_events_per_task must be positive when set")


class RuntimeBlockStream:
    """Partition a task's trusted block event stream into policy batches.

    Batches are homogeneous in task revision and active policy snapshot.  A
    caller must advance the trusted binding explicitly after an authenticated
    message or successful policy apply/readback; a block event cannot advance
    its own authority context.
    """

    def __init__(
        self,
        binding: dict[str, Any],
        *,
        limits: StreamLimits | None = None,
    ) -> None:
        _require_fields(binding, BASE_BINDING_FIELDS + POLICY_BINDING_FIELDS, "binding")
        self._binding = copy.deepcopy(binding)
        self.limits = limits or StreamLimits()
        self._open: list[dict[str, Any]] = []
        self._ready: list[dict[str, Any]] = []
        self._inflight: dict[str, dict[str, Any]] = {}
        self._seen_blocks: set[str] = set()
        self._seen_attempts: set[tuple[str, int]] = set()
        self._completed_batches: set[str] = set()
        self._issued_leases: dict[str, dict[str, Any]] = {}
        self._lease_bindings: dict[str, dict[str, Any]] = {}
        self._consumed_leases: set[str] = set()
        self._arrival_sequence = 0
        self._batch_sequence = 0
        self._terminal = False

    @property
    def binding(self) -> dict[str, Any]:
        return copy.deepcopy(self._binding)

    @property
    def pending_count(self) -> int:
        return len(self._open) + sum(len(batch["items"]) for batch in self._ready)

    @property
    def outstanding_replay_count(self) -> int:
        return len(set(self._issued_leases) - self._consumed_leases)

    def _assert_live(self) -> None:
        if self._terminal:
            raise RuntimeStreamError("the task block stream is already terminal")

    def _binding_matches(self, supplied: dict[str, Any]) -> bool:
        return all(supplied.get(field) == self._binding.get(field) for field in (
            BASE_BINDING_FIELDS + POLICY_BINDING_FIELDS
        ))

    def ingest(
        self,
        block: dict[str, Any],
        binding: dict[str, Any],
        *,
        route: str = "policy",
        source_sequence: int | None = None,
    ) -> dict[str, Any]:
        """Append one independently observed kernel block.

        ``route='parent'`` creates an immediate deterministic parent-policy
        batch.  Parent and child blocks are never mixed in one model batch.
        """

        self._assert_live()
        if route not in {"policy", "parent"}:
            raise RuntimeStreamError("block route must be policy or parent")
        _require_fields(block, REQUIRED_BLOCK_FIELDS, "block")
        _require_fields(binding, BASE_BINDING_FIELDS + POLICY_BINDING_FIELDS, "binding")
        if not self._binding_matches(binding):
            raise RuntimeStreamError("block binding is stale or cross-task")
        if (
            block["domain_id"] != binding["domain_id"]
            or block["process_epoch"] != binding["process_epoch"]
            or block["snapshot_id"] != binding["snapshot_id"]
        ):
            raise RuntimeStreamError("block identity does not match the trusted binding")
        if block["id"] in self._seen_blocks:
            raise RuntimeStreamError("duplicate block identity")
        attempt = block["attempt"]
        if not isinstance(attempt, int) or attempt < 1:
            raise RuntimeStreamError("block attempt must be a positive integer")
        attempt_key = (block["call_id"], attempt)
        if attempt_key in self._seen_attempts:
            raise RuntimeStreamError("duplicate call attempt")
        if attempt == 1 and block.get("replay_lease_ref") is not None:
            raise RuntimeStreamError("a first attempt cannot cite a replay lease")
        if attempt > 1:
            lease_id = block.get("replay_lease_ref")
            lease_binding = self._lease_bindings.get(lease_id)
            if (
                not lease_id
                or lease_id not in self._consumed_leases
                or lease_binding is None
                or lease_binding.get("call_id") != block["call_id"]
                or attempt != lease_binding.get("next_attempt")
            ):
                raise RuntimeStreamError("a replay block is not bound to a consumed lease")
        if self._ready or self._inflight:
            raise RuntimeStreamError("policy backpressure is active for an unresolved batch")
        if (
            self.limits.max_events_per_task is not None
            and len(self._seen_blocks) >= self.limits.max_events_per_task
        ):
            raise RuntimeStreamError("task block-event safety ceiling reached")

        if route == "parent" and self._open:
            self.barrier("parent-policy-fence")
        self._arrival_sequence += 1
        item = {
            "block": copy.deepcopy(block),
            "binding": copy.deepcopy(binding),
            "route": route,
            "arrival_sequence": self._arrival_sequence,
            "source_sequence": source_sequence,
        }
        self._seen_blocks.add(block["id"])
        self._seen_attempts.add(attempt_key)
        self._open.append(item)
        if route == "parent":
            return self.barrier("immutable-parent-block")
        if len(self._open) >= self.limits.max_batch_size:
            return self.barrier("batch-capacity")
        return {"sealed": False, "pending": len(self._open)}

    def barrier(self, reason: str) -> dict[str, Any]:
        """Seal the current batch at a trusted semantic or scheduling fence."""

        self._assert_live()
        if not isinstance(reason, str) or not reason.strip():
            raise RuntimeStreamError("a batch barrier reason is required")
        if not self._open:
            return {"sealed": False, "pending": 0}
        routes = {item["route"] for item in self._open}
        bindings = {_digest(item["binding"]) for item in self._open}
        if len(routes) != 1 or len(bindings) != 1:
            raise RuntimeStreamError("one batch cannot cross route or binding fences")
        if len(self._ready) >= self.limits.max_pending_batches:
            raise RuntimeStreamError("pending policy-batch safety ceiling reached")
        self._batch_sequence += 1
        material = {
            "task_runtime_id": self._binding["task_runtime_id"],
            "sequence": self._batch_sequence,
            "block_refs": [item["block"]["id"] for item in self._open],
            "binding": self._binding,
        }
        batch = {
            "schema": "RuntimeBlockBatch/1",
            "id": "runtime-batch-" + _digest(material)[:24],
            "sequence": self._batch_sequence,
            "route": next(iter(routes)),
            "barrier": reason.strip(),
            "task_binding": copy.deepcopy(self._binding),
            "items": copy.deepcopy(self._open),
        }
        self._ready.append(batch)
        self._open = []
        return {"sealed": True, "batch_id": batch["id"], "size": len(batch["items"])}

    def advance_binding(self, binding: dict[str, Any], *, reason: str) -> None:
        """Move to a new authenticated revision or applied policy snapshot."""

        self._assert_live()
        _require_fields(binding, BASE_BINDING_FIELDS + POLICY_BINDING_FIELDS, "binding")
        if any(binding[field] != self._binding[field] for field in BASE_BINDING_FIELDS):
            raise RuntimeStreamError("base execution binding cannot change in place")
        if self._open:
            self.barrier(reason)
        if self._ready or self._inflight:
            raise RuntimeStreamError("binding cannot advance while earlier batches are unresolved")
        old_revision = int(self._binding["task_revision"])
        new_revision = int(binding["task_revision"])
        old_policy_revision = int(self._binding["policy_revision"])
        new_policy_revision = int(binding["policy_revision"])
        if new_revision < old_revision or new_policy_revision < old_policy_revision:
            raise RuntimeStreamError("binding revision cannot move backwards")
        if binding == self._binding:
            raise RuntimeStreamError("binding advance must change revision or policy state")
        self._binding = copy.deepcopy(binding)

    def pop_ready(self) -> dict[str, Any] | None:
        self._assert_live()
        if self._inflight:
            raise RuntimeStreamError("only one policy batch may be in flight per task")
        if not self._ready:
            return None
        batch = self._ready.pop(0)
        self._inflight[batch["id"]] = copy.deepcopy(batch)
        return copy.deepcopy(batch)

    def complete_batch(
        self,
        batch_id: str,
        outcomes: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Record deterministic KEEP/EXPAND outcomes and issued replay leases."""

        self._assert_live()
        batch = self._inflight.pop(batch_id, None)
        if batch is None or batch_id in self._completed_batches:
            raise RuntimeStreamError("batch is unknown or already completed")
        expected = [item["block"]["id"] for item in batch["items"]]
        if not isinstance(outcomes, list) or len(outcomes) != len(expected):
            raise RuntimeStreamError("outcomes must cover the complete batch")
        actual = [item.get("block_event_ref") for item in outcomes if isinstance(item, dict)]
        if actual != expected:
            raise RuntimeStreamError("outcomes are missing, duplicated, or reordered")
        issued = []
        block_map = {item["block"]["id"]: item["block"] for item in batch["items"]}
        for item in outcomes:
            decision = item.get("decision")
            lease = item.get("replay_lease")
            if decision == "KEEP":
                if lease is not None:
                    raise RuntimeStreamError("KEEP cannot issue a replay lease")
            elif decision == "EXPAND":
                if not isinstance(lease, dict) or not lease.get("id"):
                    raise RuntimeStreamError("EXPAND requires a replay lease")
                lease_id = lease["id"]
                if lease_id in self._issued_leases:
                    raise RuntimeStreamError("replay lease identity is duplicated")
                source_block = block_map[item["block_event_ref"]]
                self._issued_leases[lease_id] = copy.deepcopy(lease)
                self._lease_bindings[lease_id] = {
                    "call_id": source_block["call_id"],
                    "next_attempt": source_block["attempt"] + 1,
                }
                issued.append(lease_id)
            else:
                raise RuntimeStreamError("outcome decision must be KEEP or EXPAND")
        self._completed_batches.add(batch_id)
        return {
            "batch_id": batch_id,
            "completed": True,
            "issued_replay_leases": issued,
        }

    def consume_replay(self, lease_id: str) -> dict[str, Any]:
        self._assert_live()
        lease = self._issued_leases.get(lease_id)
        if lease is None:
            raise RuntimeStreamError("replay lease is unknown")
        if lease_id in self._consumed_leases:
            raise RuntimeStreamError("replay lease was already consumed")
        self._consumed_leases.add(lease_id)
        return copy.deepcopy(lease)

    def finish(self) -> dict[str, Any]:
        """Close only after all batches and one-shot replays are resolved."""

        self._assert_live()
        if self._open or self._ready or self._inflight:
            raise RuntimeStreamError("task cannot finish with unresolved block batches")
        if self.outstanding_replay_count:
            raise RuntimeStreamError("task cannot finish with unconsumed replay leases")
        self._terminal = True
        return {
            "terminal": True,
            "block_events": len(self._seen_blocks),
            "batches": len(self._completed_batches),
            "replays": len(self._consumed_leases),
        }
