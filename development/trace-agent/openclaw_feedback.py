"""Validate a Trace Agent handoff inside the trusted OpenClaw controller."""


def matches_review(reply, call, denial, source):
    action = reply.get("action")
    if action not in ("KEEP", "EXPAND"):
        return False
    expected = ({"kind": "EDIT", "rule_uid": denial["rule"]["source_ref"],
                 "base_rule_hash": denial["rule_digest"], "exact_operation": denial["op"],
                 "exact_target": denial["target"]} if action == "EXPAND" else None)
    return (reply.get("status") == "validated" and reply.get("session") == call["session"]
            and reply.get("call_id") == call["id"] and reply.get("block_ref") == source
            and "rule_patch" in reply and reply["rule_patch"] == expected)
