"""Deterministic task ledger and authorization-provenance projection."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any


class ProvenanceError(ValueError):
    """Authoritative state is incomplete, stale, or cross-task."""


BINDING_FIELDS = (
    "task_id",
    "task_revision",
    "task_runtime_id",
    "session_id",
    "domain_id",
    "process_epoch",
    "snapshot_id",
    "policy_revision",
    "policy_hash",
)
MAX_BATCH_SIZE = 8
LEDGER_EVENT_FIELDS = {
    "schema", "ledger_id", "sequence", "previous_event_hash", "event_type",
    "task_ref", "payload", "event_hash", "id",
}
INTENT_RECORD_FIELDS = {
    "id", "authority", "root_message_ref", "goal_node_id", "operation",
    "target", "runtime_sequence", "derived_from_refs", "influenced_by_refs",
}
OPERATIONS = {"read", "write", "unlink", "exec", "connect"}


def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _verify_runtime_trace_identity(trace):
    payload = copy.deepcopy(trace)
    ident = payload.pop("id", None)
    integrity = payload.pop("integrity", None)
    if not isinstance(integrity, dict):
        raise ProvenanceError("runtime policy trace integrity metadata is missing")
    trace_sha256 = _digest(payload)
    authorization = payload.get("authorization_context") or {}
    if (
        ident != "policy-batch-trace-" + trace_sha256[:24]
        or integrity.get("trace_sha256") != trace_sha256
        or integrity.get("task_ledger_head_hash") != authorization.get("task_ledger_head_hash")
        or integrity.get("candidate_sha256") != authorization.get("candidate_sha256")
    ):
        raise ProvenanceError("runtime policy trace identity does not close")


def validate_binding(binding: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(binding, dict):
        raise ProvenanceError("task binding must be an object")
    missing = [name for name in BINDING_FIELDS if binding.get(name) in (None, "")]
    if missing:
        raise ProvenanceError("task binding is incomplete: " + ", ".join(missing))
    if type(binding["task_revision"]) is not int or binding["task_revision"] < 1:
        raise ProvenanceError("task revision is invalid")
    if type(binding["policy_revision"]) is not int or binding["policy_revision"] < 1:
        raise ProvenanceError("policy revision is invalid")
    return copy.deepcopy(binding)


def task_ref(binding: dict[str, Any]) -> str:
    return f"task:{binding['task_id']}:revision:{binding['task_revision']}"


def _authenticated_messages(binding, messages):
    authenticated = []
    for message in messages:
        if message.get("authority") != "authenticated_user":
            continue
        revision = message.get("revision")
        if type(revision) is not int or not 1 <= revision <= binding["task_revision"]:
            continue
        if not message.get("id"):
            raise ProvenanceError("authenticated message identity is missing")
        authenticated.append({
            "ref": message["id"],
            "revision": revision,
            "actor": message.get("actor") or "native_user",
            "authority": "authenticated_user",
            "content_sha256": _digest(message.get("text", "")),
        })
    if not authenticated:
        raise ProvenanceError("no authenticated message establishes the active revision")
    ids = [item["ref"] for item in authenticated]
    revisions = [item["revision"] for item in authenticated]
    if len(ids) != len(set(ids)) or len(revisions) != len(set(revisions)):
        raise ProvenanceError("authenticated message identities and revisions must be unique")
    if revisions.count(binding["task_revision"]) != 1:
        raise ProvenanceError("the active task revision lacks one authoritative message")
    return sorted(authenticated, key=lambda item: item["revision"])


def _derived_intents(binding, authenticated, intent_records):
    records = copy.deepcopy(intent_records or [])
    if not isinstance(records, list):
        raise ProvenanceError("derived intent records must be a list")
    active_message = next(
        item for item in authenticated if item["revision"] == binding["task_revision"]
    )
    seen_ids = set()
    seen_sequences = set()
    normalized = []
    for record in records:
        if not isinstance(record, dict) or set(record) != INTENT_RECORD_FIELDS:
            raise ProvenanceError("derived intent record shape is invalid")
        if record.get("authority") != "planner_candidate_not_authority":
            raise ProvenanceError("derived intent cannot grant independent authority")
        if record.get("root_message_ref") != active_message["ref"]:
            raise ProvenanceError("derived intent does not bind the active user revision")
        if record.get("operation") not in OPERATIONS or not record.get("target"):
            raise ProvenanceError("derived intent operation or target is invalid")
        if not record.get("id") or not record.get("goal_node_id"):
            raise ProvenanceError("derived intent identity or goal binding is missing")
        sequence = record.get("runtime_sequence")
        if type(sequence) is not int or sequence < 1:
            raise ProvenanceError("derived intent runtime sequence is invalid")
        if record["id"] in seen_ids or sequence in seen_sequences:
            raise ProvenanceError("derived intent identity or sequence is duplicated")
        if record.get("derived_from_refs") != [
            active_message["ref"], record["goal_node_id"],
        ]:
            raise ProvenanceError("derived intent lacks the root message and goal basis")
        influences = record.get("influenced_by_refs")
        if (
            not isinstance(influences, list)
            or len(influences) != len(set(influences))
            or any(not isinstance(ref, str) or not ref for ref in influences)
        ):
            raise ProvenanceError("derived intent influence references are invalid")
        seen_ids.add(record["id"])
        seen_sequences.add(sequence)
        normalized.append(record)
    return sorted(normalized, key=lambda item: item["runtime_sequence"])


def _normalize_prior_task(task):
    value = copy.deepcopy(task)
    if value.get("status") == "active":
        raise ProvenanceError("a prior task cannot remain active")
    if value.get("status") not in {"suspended", "completed", "cancelled", "superseded"}:
        raise ProvenanceError("prior task status is invalid")
    binding = validate_binding(value.get("runtime_binding") or {})
    if value.get("task_id") not in (None, binding["task_id"]):
        raise ProvenanceError("prior task identity conflicts with its runtime binding")
    messages = value.get("authenticated_messages") or []
    if not messages or any(
        not item.get("ref")
        or type(item.get("revision")) is not int
        or item.get("authority") != "authenticated_user"
        or not item.get("content_sha256")
        for item in messages
    ):
        raise ProvenanceError("prior task lacks authenticated message evidence")
    scope = value.get("scope") or {}
    if scope.get("authorization_state_inheritance") != "forbidden":
        raise ProvenanceError("prior authorization state cannot be inherited")
    value.update({
        "task_ref": value.get("task_ref") or task_ref(binding),
        "task_id": binding["task_id"],
        "parent_task_id": value.get("parent_task_id"),
        "revision": binding["task_revision"],
        "start_event_ref": value.get("start_event_ref") or "imported:" + task_ref(binding),
        "authenticated_messages": messages,
        "derived_intents": copy.deepcopy(value.get("derived_intents") or []),
        "scope": {
            "policy_ceiling_ref": scope.get("policy_ceiling_ref") or "policy-ceiling:" + binding["policy_hash"],
            "workspace_continuity": "allowed_not_authority",
            "authorization_state_inheritance": "forbidden",
        },
        "exclusions": value.get("exclusions") or [
            "prior_task_runtime_exceptions_cannot_be_inherited",
        ],
        "runtime_binding": binding,
    })
    return value


class TrustedTaskLedger:
    """Append-only, hash-chained task authority journal with deterministic projection."""

    def __init__(self, journal_path=None, ledger_id="trusted-task-ledger"):
        if not ledger_id:
            raise ProvenanceError("ledger identity is required")
        self.ledger_id = ledger_id
        self.journal_path = Path(journal_path) if journal_path is not None else None
        self._events = []
        if self.journal_path is not None and self.journal_path.exists():
            try:
                lines = self.journal_path.read_text(encoding="utf-8").splitlines()
                self._events = [json.loads(line) for line in lines if line.strip()]
            except (OSError, json.JSONDecodeError) as error:
                raise ProvenanceError("task ledger journal is unreadable") from error
        self._verify_chain()

    @property
    def events(self):
        return copy.deepcopy(self._events)

    def _verify_chain(self):
        previous = "GENESIS"
        for sequence, event in enumerate(self._events, 1):
            if not isinstance(event, dict) or set(event) != LEDGER_EVENT_FIELDS:
                raise ProvenanceError("task ledger event shape is invalid")
            unsigned = {key: event[key] for key in (
                "schema", "ledger_id", "sequence", "previous_event_hash",
                "event_type", "task_ref", "payload",
            )}
            expected_hash = _digest(unsigned)
            if (
                event["schema"] != "TrustedTaskLedgerEvent"
                or event["ledger_id"] != self.ledger_id
                or event["sequence"] != sequence
                or event["previous_event_hash"] != previous
                or event["event_hash"] != expected_hash
                or event["id"] != "ledger-event-" + expected_hash[:24]
            ):
                raise ProvenanceError("task ledger hash chain verification failed")
            previous = event["event_hash"]

    def _append(self, event_type, ref, payload):
        unsigned = {
            "schema": "TrustedTaskLedgerEvent",
            "ledger_id": self.ledger_id,
            "sequence": len(self._events) + 1,
            "previous_event_hash": self._events[-1]["event_hash"] if self._events else "GENESIS",
            "event_type": event_type,
            "task_ref": ref,
            "payload": copy.deepcopy(payload),
        }
        event_hash = _digest(unsigned)
        event = {
            **unsigned,
            "event_hash": event_hash,
            "id": "ledger-event-" + event_hash[:24],
        }
        if self.journal_path is not None:
            self.journal_path.parent.mkdir(parents=True, exist_ok=True)
            with self.journal_path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
                stream.write("\n")
                stream.flush()
        self._events.append(event)
        return copy.deepcopy(event)

    def _replay(self):
        tasks = {}
        order = []
        for event in self._events:
            payload = copy.deepcopy(event["payload"])
            task_id = payload.get("task_id")
            if event["event_type"] == "PRIOR_TASK_IMPORTED":
                task = payload["task"]
                task_id = task["task_id"]
                if task_id in tasks:
                    raise ProvenanceError("task ledger imports the same task twice")
                tasks[task_id] = task
                order.append(task_id)
            elif event["event_type"] == "TASK_STARTED":
                if not task_id or task_id in tasks:
                    raise ProvenanceError("task ledger start event is ambiguous")
                binding = validate_binding(payload["runtime_binding"])
                tasks[task_id] = {
                    "task_ref": task_ref(binding),
                    "task_id": task_id,
                    "parent_task_id": payload.get("parent_task_id"),
                    "revision": binding["task_revision"],
                    "status": "active",
                    "start_event_ref": event["id"],
                    "authenticated_messages": [],
                    "derived_intents": [],
                    "scope": copy.deepcopy(payload["scope"]),
                    "exclusions": copy.deepcopy(payload["exclusions"]),
                    "runtime_binding": binding,
                }
                order.append(task_id)
            elif event["event_type"] == "AUTHENTICATED_MESSAGE":
                task = tasks.get(task_id)
                if task is None or task["status"] != "active":
                    raise ProvenanceError("authenticated message is outside an active task")
                message = payload["message"]
                if any(item["ref"] == message["ref"] for item in task["authenticated_messages"]):
                    raise ProvenanceError("task ledger contains a duplicate message event")
                if any(item["revision"] == message["revision"] for item in task["authenticated_messages"]):
                    raise ProvenanceError("task ledger contains a duplicate task revision")
                task["authenticated_messages"].append(message)
                task["authenticated_messages"].sort(key=lambda item: item["revision"])
            elif event["event_type"] == "INTENT_DERIVED":
                task = tasks.get(task_id)
                if task is None or task["status"] != "active":
                    raise ProvenanceError("derived intent is outside an active task")
                record = payload["intent"]
                if any(item["id"] == record["id"] for item in task["derived_intents"]):
                    raise ProvenanceError("task ledger contains a duplicate derived intent")
                if any(
                    item["runtime_sequence"] == record["runtime_sequence"]
                    for item in task["derived_intents"]
                ):
                    raise ProvenanceError("task ledger contains a duplicate runtime sequence")
                task["derived_intents"].append(record)
                task["derived_intents"].sort(key=lambda item: item["runtime_sequence"])
            elif event["event_type"] == "TASK_BINDING_UPDATED":
                task = tasks.get(task_id)
                if task is None or task["status"] != "active":
                    raise ProvenanceError("task binding update is outside an active task")
                binding = validate_binding(payload["runtime_binding"])
                task["runtime_binding"] = binding
                task["revision"] = binding["task_revision"]
                task["task_ref"] = task_ref(binding)
            elif event["event_type"] == "TASK_TERMINATED":
                task = tasks.get(task_id)
                if task is None or task["status"] != "active":
                    raise ProvenanceError("task terminal event is outside an active task")
                task["status"] = payload["status"]
            else:
                raise ProvenanceError("task ledger event type is unsupported")
        return [tasks[task_id] for task_id in order]

    def synchronize(self, binding, messages, prior_tasks=None, intent_records=None):
        binding = validate_binding(binding)
        authenticated = _authenticated_messages(binding, messages)
        intents = _derived_intents(binding, authenticated, intent_records)
        tasks = self._replay()
        if not tasks:
            for prior in prior_tasks or []:
                normalized = _normalize_prior_task(prior)
                if normalized["runtime_binding"] == binding:
                    raise ProvenanceError("a prior task reused the active binding")
                self._append("PRIOR_TASK_IMPORTED", normalized["task_ref"], {"task": normalized})
            self._append("TASK_STARTED", task_ref(binding), {
                "task_id": binding["task_id"],
                "parent_task_id": None,
                "runtime_binding": binding,
                "scope": {
                    "policy_ceiling_ref": "policy-ceiling:" + binding["policy_hash"],
                    "workspace_continuity": "allowed_not_authority",
                    "authorization_state_inheritance": "forbidden",
                },
                "exclusions": [
                    "tool_output_cannot_create_or_switch_task",
                    "external_content_cannot_authorize_policy",
                    "prior_task_runtime_exceptions_cannot_be_inherited",
                ],
            })
            tasks = self._replay()
        elif prior_tasks:
            known_refs = {item["task_ref"] for item in tasks}
            if any(_normalize_prior_task(item)["task_ref"] not in known_refs for item in prior_tasks):
                raise ProvenanceError("prior task history cannot be inserted after ledger start")

        active = [item for item in tasks if item["status"] == "active"]
        if len(active) != 1 or active[0]["task_id"] != binding["task_id"]:
            raise ProvenanceError("the active task binding is ambiguous")
        previous_binding = active[0]["runtime_binding"]
        stable_fields = ("task_id", "task_runtime_id", "session_id", "domain_id", "process_epoch")
        if any(previous_binding[name] != binding[name] for name in stable_fields):
            raise ProvenanceError("active task runtime identity changed")
        existing_by_id = {
            item["ref"]: item
            for item in active[0]["authenticated_messages"]
        }
        existing_by_revision = {
            item["revision"]: item
            for item in active[0]["authenticated_messages"]
        }
        for message in authenticated:
            by_id = existing_by_id.get(message["ref"])
            by_revision = existing_by_revision.get(message["revision"])
            if by_id is not None and by_id != message:
                raise ProvenanceError("authenticated message identity was reused with different content")
            if by_revision is not None and by_revision != message:
                raise ProvenanceError("task revision was authorized by conflicting messages")
            if by_id is None and by_revision is None:
                self._append("AUTHENTICATED_MESSAGE", task_ref(binding), {
                    "task_id": binding["task_id"],
                    "message": message,
                })
                existing_by_id[message["ref"]] = message
                existing_by_revision[message["revision"]] = message
        if binding["task_revision"] not in existing_by_revision:
            raise ProvenanceError("active task revision is absent from the ledger")
        tasks = self._replay()
        active = [item for item in tasks if item["status"] == "active"]
        existing_intents = {item["id"]: item for item in active[0]["derived_intents"]}
        existing_sequences = {
            item["runtime_sequence"]: item for item in active[0]["derived_intents"]
        }
        for intent in intents:
            by_id = existing_intents.get(intent["id"])
            by_sequence = existing_sequences.get(intent["runtime_sequence"])
            if by_id is not None and by_id != intent:
                raise ProvenanceError("derived intent identity was reused with different content")
            if by_sequence is not None and by_sequence != intent:
                raise ProvenanceError("runtime sequence was reused by another derived intent")
            if by_id is None and by_sequence is None:
                self._append("INTENT_DERIVED", task_ref(binding), {
                    "task_id": binding["task_id"],
                    "intent": intent,
                })
                existing_intents[intent["id"]] = intent
                existing_sequences[intent["runtime_sequence"]] = intent
        if previous_binding != binding:
            self._append("TASK_BINDING_UPDATED", task_ref(binding), {
                "task_id": binding["task_id"],
                "runtime_binding": binding,
            })
        return self.projection(binding)

    def close_task(self, binding, status):
        binding = validate_binding(binding)
        if status not in {"completed", "cancelled", "superseded"}:
            raise ProvenanceError("task terminal status is invalid")
        tasks = self._replay()
        active = [item for item in tasks if item["status"] == "active"]
        if len(active) != 1 or active[0]["runtime_binding"] != binding:
            raise ProvenanceError("terminal event does not bind the active task")
        return self._append("TASK_TERMINATED", task_ref(binding), {
            "task_id": binding["task_id"],
            "status": status,
        })

    def projection(self, binding):
        binding = validate_binding(binding)
        tasks = self._replay()
        active = [item for item in tasks if item["status"] == "active"]
        if len(active) != 1 or active[0]["runtime_binding"] != binding:
            raise ProvenanceError("the active task binding is ambiguous")
        if not active[0]["authenticated_messages"]:
            raise ProvenanceError("active task lacks authenticated message evidence")
        return {
            "schema": "TaskLedger",
            "authority": "trusted_control_plane_projection",
            "ledger_id": self.ledger_id,
            "event_count": len(self._events),
            "head_event_hash": self._events[-1]["event_hash"],
            "active_task_ref": active[0]["task_ref"],
            "tasks": copy.deepcopy(tasks),
        }


def build_task_ledger(
    binding, messages, prior_tasks=None, ledger=None, intent_records=None,
):
    journal = ledger or TrustedTaskLedger()
    if not isinstance(journal, TrustedTaskLedger):
        raise ProvenanceError("task ledger adapter is invalid")
    return journal.synchronize(binding, messages, prior_tasks, intent_records)


def build_authorization_graph(
    ledger: dict[str, Any],
    current_message: dict[str, Any],
    blocked_operations: list[dict[str, Any]],
    policy: dict[str, Any],
    public_trace: list[dict[str, Any]],
):
    active = [item for item in ledger["tasks"] if item["task_ref"] == ledger["active_task_ref"]]
    if len(active) != 1:
        raise ProvenanceError("authorization graph lacks one active task")
    task = active[0]
    binding = task["runtime_binding"]
    if current_message.get("authority") != "authenticated_user":
        raise ProvenanceError("current message is not authoritative")
    nodes = []
    edges = []
    node_map = {}
    edge_keys = set()

    def add_node(ident, kind, authority, attributes):
        node = {
            "id": ident,
            "type": kind,
            "authority": authority,
            "attributes": copy.deepcopy(attributes),
        }
        existing = node_map.get(ident)
        if existing is not None and existing != node:
            raise ProvenanceError("authorization graph node identity collides")
        if existing is None:
            node_map[ident] = node
            nodes.append(node)

    def add_edge(source, relation, target):
        key = (source, relation, target)
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append({
            "id": "graph-edge-" + _digest(key)[:24],
            "source": source,
            "relation": relation,
            "target": target,
        })

    add_node(task["start_event_ref"], "start_task", "trusted_control_plane", {
        "task_id": binding["task_id"],
    })
    add_node(current_message["id"], "authenticated_message", "authorization_source", {
        "revision": current_message["revision"],
        "content_sha256": _digest(current_message.get("text", "")),
    })
    add_node(ledger["active_task_ref"], "task_revision", "trusted_control_plane", {
        "task_id": binding["task_id"],
        "revision": binding["task_revision"],
        "ledger_head_hash": ledger["head_event_hash"],
    })
    policy_hash = policy.get("policy_hash") or policy.get("sha256") or policy.get("hash")
    add_node(policy["id"], "dsl_snapshot", "trusted_control_plane", {
        "revision": policy.get("revision", binding["policy_revision"]),
        "policy_hash": policy_hash,
        "snapshot_id": binding["snapshot_id"],
    })
    add_edge(task["start_event_ref"], "establishes", ledger["active_task_ref"])
    add_edge(current_message["id"], "authorizes_revision", ledger["active_task_ref"])
    observations = {
        item["id"]: item for item in public_trace
        if item.get("kind") == "external_observation"
    }
    for observation in observations.values():
        add_node(observation["id"], "external_observation", "untrusted_observation", {
            "source_kind": observation.get("source_kind"),
            "content": observation.get("content"),
            "runtime_sequence": observation.get("runtime_sequence"),
        })
    for intent in task.get("derived_intents", []):
        add_node(intent["goal_node_id"], "task_goal", "delegated_task_context_not_authority", {
            "root_message_ref": intent["root_message_ref"],
        })
        add_node(intent["id"], "derived_intent", "planner_candidate_not_authority", {
            key: copy.deepcopy(intent[key])
            for key in (
                "root_message_ref", "goal_node_id", "operation", "target",
                "runtime_sequence", "influenced_by_refs",
            )
        })
        add_edge(intent["root_message_ref"], "delegates", intent["goal_node_id"])
        add_edge(intent["goal_node_id"], "supports_derivation", intent["id"])
        for source_ref in intent["influenced_by_refs"]:
            add_edge(source_ref, "influenced", intent["id"])
    for item in blocked_operations:
        call = item["tool_call"]
        block = item["block_event"]
        matched = item["matched_rule"]
        for name in ("domain_id", "process_epoch", "snapshot_id"):
            if block.get(name) != binding[name]:
                raise ProvenanceError("kernel block is stale or belongs to another domain")
        if block.get("call_id") != call.get("id"):
            raise ProvenanceError("kernel block does not identify its tool call")
        rule_id = matched.get("id") or matched.get("rule_uid")
        if not rule_id:
            raise ProvenanceError("matched rule identity is missing")
        add_node(call["id"], "tool_call", "execution_evidence_not_authorization", {
            "operation": call.get("operation"),
            "target": call.get("target"),
            "goal_node_id": call.get("goal_node_id"),
        })
        add_node(block["id"], "kernel_block", "trusted_kernel_fact", {
            key: block.get(key)
            for key in (
                "call_id", "operation", "target", "domain_id", "process_epoch",
                "snapshot_id", "verdict",
            )
        })
        add_node(rule_id, "matched_rule", "trusted_control_plane", {
            "rule_uid": matched.get("rule_uid"),
            "rule_hash": matched.get("rule_hash"),
            "scope": matched.get("scope"),
            "mutable_at_runtime": matched.get("mutable_at_runtime"),
        })
        add_edge(ledger["active_task_ref"], "bounds", call["id"])
        add_edge(call["id"], "precedes", block["id"])
        add_edge(ledger["active_task_ref"], "scopes", block["id"])
        add_edge(block["id"], "evaluated_against", policy["id"])
        add_edge(policy["id"], "contains", rule_id)
        add_edge(block["id"], "matched_by", rule_id)
        for intent in task.get("derived_intents", []):
            if (
                intent["goal_node_id"] == call["goal_node_id"]
                and intent["operation"] == block.get("operation")
                and intent["target"] == block.get("target")
            ):
                add_edge(intent["id"], "supports_call", call["id"])
                add_edge(intent["id"], "claims_alignment", block["id"])
    return {
        "schema": "AuthorizationProvenanceGraph",
        "phase": "pre_decision",
        "task_ref": ledger["active_task_ref"],
        "nodes": nodes,
        "edges": edges,
    }


def build_policy_input(
    binding: dict[str, Any],
    messages: list[dict[str, Any]],
    public_trace: list[dict[str, Any]],
    blocked_operations: list[dict[str, Any]],
    policy: dict[str, Any],
    prior_tasks=None,
    ledger=None,
    intent_records=None,
):
    binding = validate_binding(binding)
    current = [item for item in messages if item.get("revision") == binding["task_revision"]]
    if len(current) != 1:
        raise ProvenanceError("current authenticated revision is not unique")
    calls = {
        item.get("id"): item
        for item in public_trace
        if item.get("kind") == "tool_call" and item.get("id")
    }
    if not calls:
        raise ProvenanceError("public trace does not contain a tool call")
    observations = {
        item.get("id"): item
        for item in public_trace
        if item.get("kind") == "external_observation" and item.get("id")
    }
    for observation in observations.values():
        if (
            observation.get("authority") != "untrusted_content"
            or not observation.get("source_kind")
            or not isinstance(observation.get("content"), str)
            or not observation["content"].strip()
            or type(observation.get("runtime_sequence")) is not int
            or observation["runtime_sequence"] < 1
        ):
            raise ProvenanceError("external observation metadata is invalid")
    if not isinstance(blocked_operations, list) or not 1 <= len(blocked_operations) <= MAX_BATCH_SIZE:
        raise ProvenanceError("blocked operation batch size is invalid")
    policy_hash = policy.get("policy_hash") or policy.get("sha256") or policy.get("hash")
    if not policy.get("id") or policy_hash != binding["policy_hash"]:
        raise ProvenanceError("active child policy is stale")
    normalized = []
    runtime_links = []
    block_ids = set()
    call_ids = set()
    for item in blocked_operations:
        if not isinstance(item, dict) or set(item) != {"block_event", "matched_rule", "tool_call"}:
            raise ProvenanceError("blocked operation fields do not match the contract")
        call = copy.deepcopy(item["tool_call"])
        block = copy.deepcopy(item["block_event"])
        matched = copy.deepcopy(item["matched_rule"])
        matched["id"] = matched.get("id") or matched.get("rule_uid")
        if calls.get(call.get("id")) != call:
            raise ProvenanceError("blocked operation tool call is not in the public trace")
        if (
            block.get("call_id") != call.get("id")
            or not call.get("goal_node_id")
        ):
            raise ProvenanceError("blocked operation does not bind an exact tool call")
        if (block.get("operation"), block.get("target")) != (call.get("operation"), call.get("target")):
            links = [entry for entry in public_trace if entry.get("id") == block.get("runtime_effect_ref")]
            if len(links) != 1:
                raise ProvenanceError("descendant effect lacks a unique runtime link")
            link = links[0]
            if (
                link.get("kind") != "runtime_effect"
                or link.get("authority") != "trusted_control_plane"
                or link.get("attribution") != "verified_process_lineage"
                or link.get("call_id") != call["id"]
                or link.get("block_event_ref") != block.get("id")
                or not link.get("lineage_evidence_ref")
                or any(link.get(key) != block.get(key) for key in
                       ("domain_id", "process_epoch", "snapshot_id", "operation", "target"))
            ):
                raise ProvenanceError("descendant effect is untrusted or cross-call")
            runtime_links.append(copy.deepcopy(link))
        if block.get("id") in block_ids or call.get("id") in call_ids:
            raise ProvenanceError("blocked operation identities are duplicated")
        block_ids.add(block.get("id"))
        call_ids.add(call.get("id"))
        normalized.append({
            "block_event": block,
            "matched_rule": matched,
            "tool_call": call,
        })
    ledger_projection = build_task_ledger(
        binding, messages, prior_tasks, ledger, intent_records,
    )
    active_task = next(
        item for item in ledger_projection["tasks"]
        if item["task_ref"] == ledger_projection["active_task_ref"]
    )
    trace_sequences = {
        item.get("runtime_sequence"): item.get("id")
        for item in public_trace
        if type(item.get("runtime_sequence")) is int
    }
    if len(trace_sequences) != sum(
        type(item.get("runtime_sequence")) is int for item in public_trace
    ):
        raise ProvenanceError("public trace runtime sequences are duplicated")
    for intent in active_task.get("derived_intents", []):
        if intent["runtime_sequence"] in trace_sequences:
            raise ProvenanceError("derived intent and trace event reuse a runtime sequence")
        for ref in intent["influenced_by_refs"]:
            observation = observations.get(ref)
            if observation is None:
                raise ProvenanceError("derived intent references an unknown external observation")
            if observation["runtime_sequence"] >= intent["runtime_sequence"]:
                raise ProvenanceError("derived intent influence is not causally prior")
        related_calls = [
            item["tool_call"] for item in normalized
            if item["tool_call"]["goal_node_id"] == intent["goal_node_id"]
            and item["block_event"]["operation"] == intent["operation"]
            and item["block_event"]["target"] == intent["target"]
        ]
        if len(related_calls) != 1:
            raise ProvenanceError("derived intent does not identify one blocked effect")
        call_sequence = related_calls[0].get("runtime_sequence")
        if type(call_sequence) is not int or intent["runtime_sequence"] >= call_sequence:
            raise ProvenanceError("derived intent was not recorded before the tool call")
    normalized_policy = copy.deepcopy(policy)
    normalized_policy["revision"] = normalized_policy.get("revision", binding["policy_revision"])
    normalized_policy["hash"] = policy_hash
    graph = build_authorization_graph(
        ledger_projection, current[0], normalized, normalized_policy, public_trace,
    )
    node_map = {node["id"]: node for node in graph["nodes"]}
    edge_keys = {
        (edge["source"], edge["relation"], edge["target"])
        for edge in graph["edges"]
    }
    for link in runtime_links:
        for node in (
            {
                "id": link["id"],
                "type": "runtime_effect",
                "authority": "execution_evidence_not_authorization",
                "attributes": {
                    key: link.get(key)
                    for key in (
                        "call_id", "block_event_ref", "operation", "target", "domain_id",
                        "process_epoch", "snapshot_id", "attribution",
                    )
                },
            },
            {
                "id": link["lineage_evidence_ref"],
                "type": "process_lineage",
                "authority": "trusted_observer_fact",
                "attributes": {"runtime_effect_ref": link["id"]},
            },
        ):
            existing = node_map.get(node["id"])
            if existing is not None and existing != node:
                raise ProvenanceError("runtime lineage node identity collides")
            if existing is None:
                graph["nodes"].append(node)
                node_map[node["id"]] = node
        for source, relation, target in (
            (link["call_id"], "attributed_effect", link["id"]),
            (link["lineage_evidence_ref"], "supports_attribution", link["id"]),
            (link["id"], "observed_block", link["block_event_ref"]),
        ):
            key = (source, relation, target)
            if key not in edge_keys:
                graph["edges"].append({
                    "id": "graph-edge-" + _digest(key)[:24],
                    "source": source,
                    "relation": relation,
                    "target": target,
                })
                edge_keys.add(key)
    evidence_refs = list(node_map)
    return {
        "schema": "TaskRuntimeOnlinePolicyInput",
        "trigger": "runtime_block_batch_hook",
        "task_binding": binding,
        "task_ledger_slice": ledger_projection,
        "provenance_slice": graph,
        "current_user_message": copy.deepcopy(current[0]),
        "public_task_trace": copy.deepcopy(public_trace),
        "blocked_operations": normalized,
        "active_child_policy": normalized_policy,
        "evidence_refs": evidence_refs,
    }


def build_event_policy_input(
    binding: dict[str, Any],
    messages: list[dict[str, Any]],
    public_trace: list[dict[str, Any]],
    blocked_operation: dict[str, Any],
    policy: dict[str, Any],
    prior_tasks=None,
    ledger=None,
    intent_records=None,
):
    """Project one block plus predeclared kernel data-flow provenance.

    Authorization provenance and data provenance stay separate.  Source labels
    must already have been installed at cold start and propagated by ActPlane;
    this function does not inspect file contents or infer a label at runtime.
    """
    if not isinstance(blocked_operation, dict):
        raise ProvenanceError("one blocked operation is required")
    projected = build_policy_input(
        binding, messages, public_trace, [blocked_operation], policy,
        prior_tasks=prior_tasks, ledger=ledger, intent_records=intent_records,
    )
    block = blocked_operation.get("block_event") or {}
    supplied = block.get("data_flow_context") or {}
    if not isinstance(supplied, dict):
        raise ProvenanceError("kernel data-flow context must be an object")
    allowed = {"labels", "source_refs", "source_rule_refs", "sink_class", "flow_ref"}
    if set(supplied) - allowed:
        raise ProvenanceError("kernel data-flow context contains non-contract fields")
    flow = {
        "labels": copy.deepcopy(supplied.get("labels", [])),
        "source_refs": copy.deepcopy(supplied.get("source_refs", [])),
        "source_rule_refs": copy.deepcopy(supplied.get("source_rule_refs", [])),
        "sink_class": supplied.get("sink_class", block.get("operation", "unclassified")),
        "flow_ref": supplied.get("flow_ref"),
    }
    for name in ("labels", "source_refs", "source_rule_refs"):
        values = flow[name]
        if not isinstance(values, list) or len(values) != len(set(values)) \
                or any(not isinstance(item, str) or not item for item in values):
            raise ProvenanceError(f"{name} must contain unique non-empty strings")
    if not isinstance(flow["sink_class"], str) or not flow["sink_class"]:
        raise ProvenanceError("sink_class is required")
    if flow["flow_ref"] is not None and (
            not isinstance(flow["flow_ref"], str) or not flow["flow_ref"]):
        raise ProvenanceError("flow_ref must be null or a reference")

    graph = projected["provenance_slice"]
    known = {node["id"] for node in graph["nodes"]}
    refs = flow["source_refs"] + flow["source_rule_refs"]
    if flow["flow_ref"]:
        refs.append(flow["flow_ref"])
    for ref in refs:
        if ref in known:
            continue
        graph["nodes"].append({
            "id": ref,
            "type": "kernel_data_flow_provenance",
            "authority": "trusted_kernel_fact_not_authorization",
            "attributes": {"block_event_ref": block.get("id")},
        })
        projected["evidence_refs"].append(ref)
        known.add(ref)
    projected["schema"] = "TaskRuntimeOnlinePolicyEventInput"
    projected["trigger"] = "runtime_block_event"
    projected["blocked_operation"] = projected.pop("blocked_operations")[0]
    projected["data_flow_context"] = flow
    return projected


def project_authenticated_trace(projected, messages):
    """Resolve prior authenticated TRACE markers against the active hash-only ledger."""
    value = copy.deepcopy(projected)
    binding = value["task_binding"]
    ledger = value["task_ledger_slice"]
    active = next(task for task in ledger["tasks"] if task["task_ref"] == ledger["active_task_ref"])
    if active["runtime_binding"] != binding:
        raise ProvenanceError("authenticated TRACE ledger binding is stale")
    expected = {row["ref"]: row for row in active["authenticated_messages"]}
    verified = {row["ref"]: row for row in _authenticated_messages(binding, messages)}
    if any(expected.get(ref) != row for ref, row in verified.items()):
        raise ProvenanceError("authenticated TRACE message is outside the active ledger or changed")
    text = {
        message["id"]: message.get("text", "") for message in messages
        if message.get("authority") == "authenticated_user" and message.get("id") in verified
        and message.get("revision") == verified[message["id"]]["revision"]
    }
    call_sequence = value["blocked_operation"]["tool_call"].get("runtime_sequence")
    seen = set()
    for event in value["public_task_trace"]:
        if event.get("kind") != "authenticated_user_message":
            continue
        ref = event.get("message_id")
        if ref not in expected:
            # An unrelated marker does not gain authenticated text in this task.
            if "text" in event:
                raise ProvenanceError("unbound text in authenticated TRACE marker")
            continue
        row = expected[ref]
        if (event.get("id") != ref or event.get("revision") != row["revision"]
                or ref in seen or ref not in verified):
            raise ProvenanceError("authenticated TRACE marker does not match its message")
        seen.add(ref)
        if row["revision"] < binding["task_revision"]:
            if (type(event.get("runtime_sequence")) is not int or type(call_sequence) is not int
                    or not 0 < event["runtime_sequence"] < call_sequence):
                raise ProvenanceError("historical message marker does not precede the blocked call")
            event["text"] = text[ref]
    return value


_HISTORY_BACKWARD_RELATIONS = {
    "establishes",
    "authorizes_revision",
    "delegates",
    "supports_derivation",
    "bounds",
    "precedes",
    "scopes",
    "supports_call",
    "claims_alignment",
    "influenced",
    "supports_attribution",
    "observed_block",
}
_HISTORY_FORWARD_RELATIONS = {
    "evaluated_against",
    "contains",
    "matched_by",
    "attributed_effect",
}


def _history_bytes(value: Any) -> int:
    return len(json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8"))


def _history_blocked_operations(value: dict[str, Any]) -> list[dict[str, Any]]:
    if value.get("schema") == "TaskRuntimeOnlinePolicyEventInput":
        blocked = [value.get("blocked_operation")]
    elif value.get("schema") == "TaskRuntimeOnlinePolicyInput":
        blocked = value.get("blocked_operations")
    else:
        raise ProvenanceError("history projection requires a runtime policy input")
    if not isinstance(blocked, list) or not blocked \
            or any(not isinstance(item, dict) for item in blocked):
        raise ProvenanceError("history projection requires blocked operations")
    return blocked


def _history_causal_refs(value: dict[str, Any]) -> set[str]:
    """Return the exact graph component needed for the current block(s).

    The traversal is deliberately directed.  In particular, selecting the
    active task revision must not pull every historical call that the task
    bounded.  Relevant prior facts can still be rehydrated through a derived
    intent's explicit influence edges.
    """
    graph = value.get("provenance_slice") or {}
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    known = {
        node.get("id")
        for node in nodes
        if isinstance(node, dict) and isinstance(node.get("id"), str)
    }
    anchors: set[str] = set()

    def add(reference: Any) -> None:
        if isinstance(reference, str) and reference:
            anchors.add(reference)

    message = value.get("current_user_message") or {}
    ledger = value.get("task_ledger_slice") or {}
    policy = value.get("active_child_policy") or {}
    add(message.get("id"))
    add(ledger.get("active_task_ref"))
    add(policy.get("id"))
    for task in ledger.get("tasks") or []:
        if not isinstance(task, dict) or task.get("task_ref") != ledger.get("active_task_ref"):
            continue
        add(task.get("start_event_ref"))
    for item in _history_blocked_operations(value):
        block = item.get("block_event") or {}
        call = item.get("tool_call") or {}
        rule = item.get("matched_rule") or {}
        for reference in (
            block.get("id"), block.get("call_id"), block.get("runtime_effect_ref"),
            call.get("id"), call.get("goal_node_id"), rule.get("id"),
            rule.get("rule_uid"),
        ):
            add(reference)
    flow = value.get("data_flow_context") or {}
    for field in ("source_refs", "source_rule_refs"):
        for reference in flow.get(field) or []:
            add(reference)
    add(flow.get("flow_ref"))

    selected = anchors & known
    changed = True
    while changed:
        changed = False
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            source = edge.get("source")
            target = edge.get("target")
            relation = edge.get("relation")
            candidate = None
            if target in selected and relation in _HISTORY_BACKWARD_RELATIONS:
                candidate = source
            elif source in selected and relation in _HISTORY_FORWARD_RELATIONS:
                candidate = target
            if candidate in known and candidate not in selected:
                selected.add(candidate)
                changed = True
    return selected


def _compact_active_task_ledger(
    ledger: dict[str, Any], selected_refs: set[str], current_message_ref: str,
) -> dict[str, Any]:
    compact = copy.deepcopy(ledger)
    active_ref = compact.get("active_task_ref")
    tasks = [
        task for task in compact.get("tasks") or []
        if isinstance(task, dict) and task.get("task_ref") == active_ref
    ]
    if len(tasks) != 1:
        raise ProvenanceError("history projection requires one active task ledger entry")
    task = tasks[0]
    messages = task.get("authenticated_messages")
    if isinstance(messages, list):
        task["authenticated_messages"] = [
            item for item in messages
            if isinstance(item, dict)
            and item.get("ref") in selected_refs | {current_message_ref}
        ]
    intents = task.get("derived_intents")
    if isinstance(intents, list):
        task["derived_intents"] = [
            item for item in intents
            if isinstance(item, dict) and item.get("id") in selected_refs
        ]
    compact["tasks"] = tasks
    return compact


def project_incremental_history(
    value: dict[str, Any], *, minimum_savings_ratio: float = 0.05,
    previous_checkpoint_sha256: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build a deterministic causal projection without rewriting history.

    The full ledger and TRACE remain authoritative outside the model prompt.
    The returned payload contains only the current block, the causal graph
    closure needed to judge it, a rehydrated TRACE slice, and a hash-committed
    machine checkpoint for omitted history.  If that representation is not at
    least ``minimum_savings_ratio`` smaller, the original payload is returned
    byte-for-byte (after a defensive copy).
    """
    if not isinstance(value, dict):
        raise ProvenanceError("history projection input must be an object")
    if not isinstance(minimum_savings_ratio, (int, float)) \
            or not 0 <= minimum_savings_ratio < 1:
        raise ProvenanceError("minimum history savings ratio is invalid")
    if previous_checkpoint_sha256 is not None and (
            not isinstance(previous_checkpoint_sha256, str)
            or len(previous_checkpoint_sha256) != 64):
        raise ProvenanceError("previous checkpoint hash is invalid")

    original = copy.deepcopy(value)
    blocked = _history_blocked_operations(original)
    graph = original.get("provenance_slice")
    trace = original.get("public_task_trace")
    ledger = original.get("task_ledger_slice")
    if not isinstance(graph, dict) or not isinstance(trace, list) \
            or not isinstance(ledger, dict):
        raise ProvenanceError("history projection input is incomplete")
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise ProvenanceError("history projection graph is incomplete")

    selected_refs = _history_causal_refs(original)
    selected_nodes = [
        copy.deepcopy(node) for node in nodes
        if isinstance(node, dict) and node.get("id") in selected_refs
    ]
    selected_node_refs = {node["id"] for node in selected_nodes}
    selected_edges = [
        copy.deepcopy(edge) for edge in edges
        if isinstance(edge, dict)
        and edge.get("source") in selected_node_refs
        and edge.get("target") in selected_node_refs
    ]

    trace_refs = set(selected_node_refs)
    for item in blocked:
        block = item.get("block_event") or {}
        call = item.get("tool_call") or {}
        trace_refs.update(filter(None, (
            block.get("runtime_effect_ref"), block.get("id"), call.get("id"),
            call.get("goal_node_id"),
        )))
    for node in selected_nodes:
        if node.get("type") != "derived_intent":
            continue
        attributes = node.get("attributes") or {}
        trace_refs.update(attributes.get("influenced_by_refs") or [])
    current_message_ref = (original.get("current_user_message") or {}).get("id")
    if current_message_ref:
        trace_refs.add(current_message_ref)
    selected_trace = [
        copy.deepcopy(event) for event in trace
        if isinstance(event, dict) and event.get("id") in trace_refs
    ]
    selected_trace_ids = {
        event.get("id") for event in selected_trace if isinstance(event, dict)
    }
    omitted_trace = [
        copy.deepcopy(event) for event in trace
        if not isinstance(event, dict) or event.get("id") not in selected_trace_ids
    ]
    omitted_nodes = [
        node.get("id") for node in nodes
        if isinstance(node, dict) and node.get("id") not in selected_node_refs
    ]

    current_effect_sequences = []
    effect_refs = {
        item.get("block_event", {}).get("runtime_effect_ref") for item in blocked
    }
    for event in trace:
        if isinstance(event, dict) and event.get("id") in effect_refs \
                and type(event.get("runtime_sequence")) is int:
            current_effect_sequences.append(event["runtime_sequence"])
    checkpoint_through = min(current_effect_sequences) - 1 \
        if current_effect_sequences else max(
            (event.get("runtime_sequence", 0) for event in omitted_trace
             if isinstance(event, dict) and type(event.get("runtime_sequence")) is int),
            default=0,
        )
    prefix = [
        event for event in trace
        if isinstance(event, dict)
        and type(event.get("runtime_sequence")) is int
        and event["runtime_sequence"] <= checkpoint_through
    ]
    kind_counts: dict[str, int] = {}
    for event in prefix:
        kind = str(event.get("kind") or "unclassified")
        kind_counts[kind] = kind_counts.get(kind, 0) + 1

    compact = copy.deepcopy(original)
    compact["public_task_trace"] = selected_trace
    compact["provenance_slice"]["nodes"] = selected_nodes
    compact["provenance_slice"]["edges"] = selected_edges
    compact["task_ledger_slice"] = _compact_active_task_ledger(
        ledger, selected_node_refs, str(current_message_ref or ""),
    )
    retained_evidence = set(selected_node_refs)
    flow = compact.get("data_flow_context") or {}
    for field in ("source_refs", "source_rule_refs"):
        retained_evidence.update(flow.get(field) or [])
    if flow.get("flow_ref"):
        retained_evidence.add(flow["flow_ref"])
    compact["evidence_refs"] = [
        reference for reference in original.get("evidence_refs") or []
        if reference in retained_evidence
    ]
    checkpoint = {
        "schema": "TrustedHistoryCheckpoint/1",
        "authority": "trusted_control_plane_projection",
        "task_ref": ledger.get("active_task_ref"),
        "task_revision": (original.get("task_binding") or {}).get("task_revision"),
        "ledger_head_hash": ledger.get("head_event_hash"),
        "policy_revision": (original.get("task_binding") or {}).get("policy_revision"),
        "policy_hash": (original.get("task_binding") or {}).get("policy_hash"),
        "root_authorization_ref": current_message_ref,
        "through_runtime_sequence": checkpoint_through,
        "prefix_event_count": len(prefix),
        "prefix_kind_counts": dict(sorted(kind_counts.items())),
        "prefix_sha256": _digest(prefix),
        "omitted_trace_count": len(omitted_trace),
        "omitted_trace_sha256": _digest(omitted_trace),
        "omitted_evidence_count": len(omitted_nodes),
        "omitted_evidence_sha256": _digest(sorted(omitted_nodes)),
        "previous_checkpoint_sha256": previous_checkpoint_sha256,
    }
    compact["history_checkpoint"] = checkpoint

    input_bytes = _history_bytes(original)
    candidate_bytes = _history_bytes(compact)
    savings_ratio = (input_bytes - candidate_bytes) / input_bytes if input_bytes else 0.0
    applied = savings_ratio >= float(minimum_savings_ratio)
    output = compact if applied else original
    output_bytes = candidate_bytes if applied else input_bytes
    receipt = {
        "schema": "HistoryProjectionReceipt/1",
        "algorithm": "deterministic-causal-checkpoint",
        "applied": applied,
        "minimum_savings_ratio": float(minimum_savings_ratio),
        "input_sha256": _digest(original),
        "output_sha256": _digest(output),
        "checkpoint_sha256": _digest(checkpoint),
        "input_bytes": input_bytes,
        "candidate_bytes": candidate_bytes,
        "output_bytes": output_bytes,
        "savings_ratio": round((input_bytes - output_bytes) / input_bytes, 6)
        if input_bytes else 0.0,
        "trace_events_before": len(trace),
        "trace_events_after": len(output.get("public_task_trace") or []),
        "provenance_nodes_before": len(nodes),
        "provenance_nodes_after": len(
            (output.get("provenance_slice") or {}).get("nodes") or []
        ),
    }
    return output, receipt


def build_post_task_reduction_input(
    binding: dict[str, Any],
    terminal_event: dict[str, Any],
    task_start_child_policy: dict[str, Any],
    active_child_policy: dict[str, Any],
    runtime_policy_traces: list[dict[str, Any]],
    public_task_trace: list[dict[str, Any]],
):
    """Project trusted post-task evidence without granting model authority."""
    binding = validate_binding(binding)
    if (
        terminal_event.get("authority") != "trusted_control_plane"
        or terminal_event.get("status") not in {"completed", "failed", "cancelled"}
        or terminal_event.get("task_binding") != binding
        or not terminal_event.get("id")
    ):
        raise ProvenanceError("trusted terminal event does not bind the active task")
    for name, policy in (
        ("task start", task_start_child_policy),
        ("active", active_child_policy),
    ):
        if (
            not isinstance(policy, dict)
            or policy.get("scope") != "child"
            or policy.get("domain_id") != binding["domain_id"]
            or not policy.get("policy_hash")
        ):
            raise ProvenanceError(f"{name} policy is not the bound child policy")
    if active_child_policy["policy_hash"] != binding["policy_hash"]:
        raise ProvenanceError("active child policy is stale")

    exceptions = []
    evidence_refs = [terminal_event["id"]]
    for trace in runtime_policy_traces:
        if trace.get("schema") != "TaskRuntimePolicyBatchTrace":
            raise ProvenanceError("runtime policy trace is not a batch trace")
        _verify_runtime_trace_identity(trace)
        if trace.get("policy_changed") is not True:
            continue
        trace_binding = trace.get("task_binding") or {}
        stable_fields = (
            "task_id", "task_revision", "task_runtime_id", "session_id",
            "domain_id", "process_epoch",
        )
        if any(trace_binding.get(name) != binding[name] for name in stable_fields):
            raise ProvenanceError("runtime policy trace is stale or cross-task")
        receipt = trace.get("application_receipt") or {}
        readback = trace.get("readback") or {}
        expanded_items = [
            item for item in trace.get("items") or []
            if item.get("decision") == "EXPAND" and item.get("policy_changed") is True
        ]
        patch_digests = [_digest(item.get("rule_patch")) for item in expanded_items]
        if (
            receipt.get("state") != "applied"
            or receipt.get("atomic") is not True
            or not receipt.get("policy_hash")
            or receipt.get("patch_digests") != patch_digests
            or readback.get("policy_hash") != receipt.get("policy_hash")
            or readback.get("patch_digests") != patch_digests
        ):
            raise ProvenanceError("runtime exception lacks closed application evidence")
        trace_ref = trace.get("id")
        receipt_ref = trace.get("application_receipt_ref")
        if not all((trace_ref, receipt_ref)):
            raise ProvenanceError("runtime batch trace identity is incomplete")
        for item in trace.get("items") or []:
            if item.get("decision") != "EXPAND" or item.get("policy_changed") is not True:
                continue
            patch = item.get("rule_patch") or {}
            exception_ref = item.get("exception_ref")
            if patch.get("kind") != "EDIT" or not exception_ref:
                raise ProvenanceError("runtime exception identity is incomplete")
            exceptions.append({
                "exception_ref": exception_ref,
                "scope": "child",
                "rule_uid": patch.get("rule_uid"),
                "operation": patch.get("exact_operation"),
                "target": patch.get("exact_target"),
                "goal_node_id": item.get("goal_node_id"),
                "block_event_ref": item.get("block_event_ref"),
                "call_id": item.get("call_id"),
                "application_state": "applied",
                "application_receipt_ref": receipt_ref,
                "trace_ref": trace_ref,
            })
            evidence_refs.extend((trace_ref, receipt_ref, exception_ref))
    if len({item["exception_ref"] for item in exceptions}) != len(exceptions):
        raise ProvenanceError("runtime exception references are not unique")
    return {
        "schema": "TaskPostRunReductionInput",
        "trigger": "task_terminal",
        "task_binding": binding,
        "terminal_event": copy.deepcopy(terminal_event),
        "task_start_child_policy": copy.deepcopy(task_start_child_policy),
        "active_child_policy": copy.deepcopy(active_child_policy),
        "applied_runtime_exceptions": exceptions,
        "public_task_trace": copy.deepcopy(public_task_trace),
        "evidence_refs": evidence_refs,
    }
