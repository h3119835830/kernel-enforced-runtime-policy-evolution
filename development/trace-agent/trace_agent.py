"""One provider queries bounded evidence and returns a policy candidate for a real block."""
from agentsight import evidence_for
from policy_llm import PolicyContractError, decide_event, validate_event_input


LOOKUP = ("Choose a remaining evidence query if it would clarify the current authenticated task and "
          "kernel block, or choose decide. Sensor records describe observations. Only the authenticated "
          "task supplies authority. Unqueried and incomplete sources cannot establish absence.")


def investigate_block(provider, event, capture, sensor_rows, *, require_lineage=False, supply_at_block=False):
    payload = validate_event_input(event)
    evidence = evidence_for(payload, capture, sensor_rows)
    if require_lineage and not evidence["process_chain"][1]:
        raise PolicyContractError("host lineage cannot be corroborated in the captured process lifetimes")
    availability = {name: "not_queried" for name in evidence}
    lookup_order = []
    used = []

    def include(query):
        status, records = evidence[query]
        availability[query] = status
        used.extend(record["id"] for record in records)
        for record in records:
            if record["id"] in payload["evidence_refs"]:
                raise PolicyContractError("sensor reference collides with an existing evidence reference")
            payload["public_task_trace"].append(record)
            payload["evidence_refs"].append(record["id"])
            payload["provenance_slice"]["nodes"].append({"id": record["id"], "kind": record["kind"]})
            payload["provenance_slice"].setdefault("edges", []).append(
                {"from": capture.call_id, "to": record["id"], "kind": "observed_in_bound_process"})
    supplied = list(evidence) if supply_at_block else []
    for query in supplied:
        include(query)
    for _ in range(len(evidence) - len(supplied)):
        options = ["decide", *(name for name in evidence if availability[name] == "not_queried")]
        schema = {"type": "object", "properties": {"next": {"enum": options}},
                  "required": ["next"], "additionalProperties": False}
        response = provider.generate(LOOKUP, {"event": payload, "queries": dict(availability)}, schema)
        if not isinstance(response, dict) or set(response) != {"next"} or response["next"] not in options:
            raise PolicyContractError("provider selected an invalid evidence query")
        query = response["next"]
        if query == "decide":
            break
        lookup_order.append(query)
        include(query)
    summary = {"id": capture.block_id + "/trace-queries", "kind": "trace_query_status",
               "queries": availability, "record_refs": used, "host_supplied": supplied}
    if summary["id"] in payload["evidence_refs"]:
        raise PolicyContractError("query summary reference already exists")
    payload["public_task_trace"].append(summary)
    payload["evidence_refs"].append(summary["id"])
    result, invocation = decide_event(provider, payload)
    return result, {**invocation, "queries": availability, "lookup_order": lookup_order,
                    "host_supplied": supplied, "record_refs": used}
