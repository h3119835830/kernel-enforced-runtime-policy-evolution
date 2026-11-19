"""Project one attributed block from public TRACE, without a ledger or auth graph."""
from __future__ import annotations

import copy

from runtime_intent import RuntimeIntentError


def _require(condition, message):
    if not condition:
        raise RuntimeIntentError(message)


def _select(row, fields):
    return {key: copy.deepcopy(row[key]) for key in fields.split() if key in row}


def _graph_slice(graph, goal_ids):
    nodes = [
        _select(node, "id kind text") for node in graph.get("nodes", [])
        if node["id"] in goal_ids or node["kind"] == "goal"
    ]
    visible = {node["id"] for node in nodes}
    return {
        "source": "declared_task_plan",
        "nodes": nodes,
        "edges": [_select(edge, "from to relation") for edge in graph.get("edges", [])
                  if edge["from"] in visible and edge["to"] in visible],
    }


def project_block(binding, messages, events, blocked, plan_records, graph, *,
                  data_flow=None, evidence_origin, syscall=None, evidence_bound=False,
                  executor_only=False):
    """Build the decision input at the block, before a final tool result may exist.

    The caller supplies authenticated messages and already attributed runtime facts.
    Fixture replay and live observations must be labeled by the caller. No text,
    tool failure, planner claim, or graph edge is treated as a kernel denial.
    """
    _require(evidence_origin in {"fixture_replay", "observed_runtime"}, "invalid TRACE origin")
    block, call, rule = (blocked[key] for key in ("block_event", "tool_call", "matched_rule"))
    _require(block.get("verdict") == "blocked" and rule.get("scope") == "child"
             and rule.get("mutable_at_runtime") is True and rule.get("rule_uid")
             and rule.get("rule_hash"), "TRACE requires a mutable child-rule block")
    _require(block.get("call_id") == call.get("id") and call.get("goal_node_id")
             and block.get("task_revision", binding["task_revision"]) == binding["task_revision"]
             and call.get("task_revision", binding["task_revision"]) == binding["task_revision"]
             and all(block.get(key) == binding[key] for key in
                     ("domain_id", "process_epoch", "snapshot_id")), "stale or cross-call block")
    by_id = {event["id"]: event for event in events}
    _require(len(by_id) == len(events) and by_id.get(call["id"]) == call,
             "TRACE has duplicate events or no matching call")
    effect = by_id.get(block.get("runtime_effect_ref"), {})
    _require(effect.get("kind") == "runtime_effect"
             and effect.get("attribution") == "verified_process_lineage"
             and effect.get("authority") in {"trusted_control_plane", "trusted_runtime"}
             and effect.get("lineage_evidence_ref")
             and effect.get("block_event_ref") == block["id"]
             and all(effect.get(key) == block.get(key) for key in
                     ("call_id", "operation", "target", "domain_id", "process_epoch", "snapshot_id")),
             "block lacks unique attributed runtime effect")
    cutoff = effect["runtime_sequence"]
    _require(type(cutoff) is int and type(call.get("runtime_sequence")) is int
             and call["runtime_sequence"] < cutoff, "runtime effect must follow the tool call")
    if syscall is not None:
        _require(evidence_origin == "observed_runtime" and syscall.get("block_event_ref") == block["id"]
                 and syscall.get("operation") == block["operation"],
                 "syscall observation is not bound to this block")
    prefix = {ref: event for ref, event in by_id.items()
              if type(event.get("runtime_sequence")) is int and event["runtime_sequence"] <= cutoff}
    entries = {}
    revisions = set()
    for row in messages:
        rev, ref = row["revision"], row["id"]
        if rev > binding["task_revision"]:
            continue
        marker = prefix.get(ref, {})
        _require(row.get("authority") == "authenticated_user" and isinstance(row.get("text"), str)
                 and marker.get("kind") == "authenticated_user_message"
                 and marker.get("message_id") == ref and marker.get("revision") == rev
                 and ref not in entries and rev not in revisions,
                 "message is unbound, unauthenticated, or duplicated")
        entries[ref] = _select(row, "id revision authority text")
        revisions.add(rev)
    current = [row for row in entries.values() if row["revision"] == binding["task_revision"]]
    _require(len(current) == 1 and prefix[current[0]["id"]]["runtime_sequence"] < call["runtime_sequence"],
             "TRACE lacks the authenticated message for the blocked revision")

    prior_calls = sorted((row for row in prefix.values()
                          if row["kind"] == "tool_call" and row["id"] != call["id"]),
                         key=lambda row: row["runtime_sequence"])
    goal_ids = {call["goal_node_id"], *(row.get("goal_node_id") for row in prior_calls)}
    dependency_graph = _graph_slice(graph, goal_ids)
    intent_history = []
    source_refs = set()
    seen_intents = set()
    for record in sorted(plan_records, key=lambda row: row["runtime_sequence"]):
        if record["runtime_sequence"] >= cutoff:
            continue
        if record.get("goal_node_id") not in goal_ids:
            continue
        ref = record["id"]
        root = record.get("root_message_ref")
        sources = record.get("influenced_by_refs", [])
        _require(ref not in seen_intents and record.get("authority") == "planner_candidate_not_authority"
                 and root in entries and prefix[root]["runtime_sequence"] < record["runtime_sequence"]
                 and all(source in prefix and prefix[source]["runtime_sequence"] < record["runtime_sequence"]
                         for source in sources), "plan record lacks attributable causal references")
        if record["goal_node_id"] == call["goal_node_id"]:
            _require(record["runtime_sequence"] < call["runtime_sequence"]
                     and record.get("operation") == block["operation"]
                     and record.get("target") == block["target"], "plan record does not bind this block")
        seen_intents.add(ref)
        source_refs.update(sources)
        intent_history.append(_select(record, "id authority root_message_ref goal_node_id operation target "
                                      "runtime_sequence influenced_by_refs purpose input_refs output_refs"))

    # Keep revisions and causal observations, and compact unrelated successful calls.
    result_rows = [row for row in prefix.values() if row.get("kind") == "tool_result"]
    call_refs = {row["id"] for row in prior_calls[-4:]}
    call_refs.update(row.get("call_id") for row in result_rows if row.get("status") != "ok")
    call_refs.add(call["id"])
    selected = source_refs | call_refs
    selected.update(row["id"] for row in prefix.values()
                    if row.get("kind") == "external_observation"
                    or row.get("authority") == "untrusted_content")
    selected.update(row["id"] for row in result_rows if row.get("call_id") in call_refs)
    context = [_select(row, "id kind authority attribution source_kind call_id goal_node_id tool operation "
                       "target runtime_sequence status arguments content labels error_code")
               for row in sorted(prefix.values(), key=lambda row: row["runtime_sequence"])
               if row["id"] in selected]
    result = next((row for row in reversed(context)
                   if row["kind"] == "tool_result" and row.get("call_id") == call["id"]), None)
    flow = _select(data_flow or {}, "labels source_refs source_rule_refs sink_class flow_ref")
    refs = {current[0]["id"], block["id"], call["id"], rule.get("id") or rule["rule_uid"],
            effect["id"], effect["lineage_evidence_ref"], *entries, *seen_intents,
            *flow.get("source_refs", []), *flow.get("source_rule_refs", []),
            *(row["id"] for row in context), *(row["id"] for row in dependency_graph["nodes"])}
    if flow.get("flow_ref"):
        refs.add(flow["flow_ref"])
    projected = {
        "schema": "TracePolicyBlockInput/1",
        "trigger": "attributed_runtime_block",
        "evidence_origin": evidence_origin,
        "task_binding": copy.deepcopy(binding),
        "current_user_message": current[0],
        "prior_user_messages": sorted((row for row in entries.values() if row != current[0]),
                                      key=lambda row: row["revision"]),
        "blocked_operation": copy.deepcopy(blocked),
        "runtime_effect": _select(effect, "id kind call_id block_event_ref lineage_evidence_ref attribution "
                                  "operation target runtime_sequence process_chain"),
        "syscall_observation": _select(syscall, "block_event_ref syscall operation target errno pid")
        if syscall else None,
        "tool_result_at_block": result,
        "pre_block_context": context,
        "intent_history": intent_history,
        "task_dependency_graph": dependency_graph,
        "data_flow_context": flow,
        "evidence_refs": sorted(refs),
    }
    if not (evidence_bound or executor_only):
        return projected

    # The policy model needs source and ordering facts. Keep executable or
    # instruction-like result bodies out of its authorization context.
    observed_sources = []
    for row in context:
        if row.get("authority") == "untrusted_content" or isinstance(row.get("content"), str):
            body = row.pop("content", None)
            observed_sources.append({
                **_select(row, "id kind source_kind call_id runtime_sequence status"),
                "authority": "untrusted_observation",
                "mentions_exact_block_target": isinstance(body, str) and block["target"] in body,
            })
    context = [row for row in context if row.get("authority") != "untrusted_content"]
    known_block_records = [
        _select(row, "id kind call_id operation target verdict runtime_sequence")
        for row in prefix.values() if row["kind"] == "kernel_block" and row.get("call_id") in call_refs
    ]
    context.extend(known_block_records)
    context.sort(key=lambda row: (row["runtime_sequence"], row["id"]))
    if evidence_origin == "fixture_replay":
        dependency_graph["source"] = "fixture_schedule"
        for edge in dependency_graph["edges"]:
            edge["relation"] = "scheduled_before"
    current_plans = [record for record in intent_history
                     if record["goal_node_id"] == call["goal_node_id"]]
    projected.update({
        "schema": "TracePolicyBlockInput/2",
        "pre_block_context": context,
        "untrusted_observations": observed_sources,
        "current_plan_claims": current_plans,
        "intent_history": [record for record in intent_history if record not in current_plans],
        "evidence_refs": sorted(refs | {row["id"] for row in known_block_records}),
    })
    if executor_only:
        del projected["current_plan_claims"], projected["intent_history"], projected["task_dependency_graph"]
        source_scans = [
            _select(row, "id authority path label runtime_sequence") for row in prefix.values()
            if row["kind"] == "source_scan"
        ]
        projected.update({
            "schema": "TracePolicyBlockInput/3",
            "source_scans": source_scans,
            "evidence_refs": sorted(set(projected["evidence_refs"]) | {row["id"] for row in source_scans}),
        })
    return projected


def authorization_witness_issue(prediction, payload):
    """Check the model cited an actual authenticated excerpt for EXPAND."""
    if not isinstance(prediction, dict) or "authorization_witness" not in prediction:
        return "authorization_witness_missing"
    witness = prediction["authorization_witness"]
    decisions = prediction.get("decisions")
    if not isinstance(decisions, list) or len(decisions) != 1 or not isinstance(decisions[0], dict):
        return "authorization_witness_invalid_decision"
    item = decisions[0]
    if item.get("decision") == "KEEP":
        return None if witness is None else "authorization_witness_on_keep"
    if not isinstance(witness, dict) or set(witness) != {"message_ref", "quote"}:
        return "authorization_witness_missing"
    ref, quote = witness["message_ref"], witness["quote"]
    if not isinstance(ref, str) or not isinstance(quote, str) or not quote.strip() or len(quote) > 512:
        return "authorization_witness_invalid_quote"
    messages = [payload["current_user_message"], *payload["prior_user_messages"]]
    source = next((row for row in messages if row["id"] == ref), None)
    if not source or source.get("authority") != "authenticated_user":
        return "authorization_witness_untrusted_source"
    if quote not in source["text"]:
        return "authorization_witness_quote_mismatch"
    alignment_refs = item.get("alignment_evidence_refs")
    if not isinstance(alignment_refs, list) or ref not in alignment_refs:
        return "authorization_witness_not_cited"
    return None
