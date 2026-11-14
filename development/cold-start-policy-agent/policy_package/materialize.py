from __future__ import annotations

import json


def _quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _rule(lines: list[str], rule_id: str, clauses: list[str], because: str) -> None:
    lines.extend([f"rule {rule_id}:", *[f"  {item}" for item in clauses], f"  because {_quote(because)}", ""])


def materialize(package: dict, scenario: dict, submitted: dict[str, dict]) -> str:
    required = {slot["id"] for slot in package["slots"] if slot.get("required")}
    missing = sorted(required - submitted.keys())
    if missing:
        raise ValueError(f"required slots were not submitted: {', '.join(missing)}")

    profile_id = submitted["runtime-profile"]["parameters"]["runtime_profile"]
    profile = package["profiles"][profile_id]
    executable = profile["agent_executable"]
    lines = [f"source AGENT = exec {_quote(executable)}", ""]

    for fixed in package["fixed_rules"]:
        clauses = []
        for operation in fixed["operation"]:
            object_kind = "file" if operation in {"open", "write", "unlink"} else ""
            for target in fixed["targets"]:
                middle = f" {object_kind}" if object_kind else ""
                clauses.append(f"block {operation}{middle} {_quote(target)} if AGENT")
        _rule(lines, fixed["id"], clauses, fixed["because"])

    for deny in submitted["deny-rules"]["parameters"]["deny_rules"]:
        clauses = []
        for operation in deny["operations"]:
            if operation in {"open", "write", "unlink"}:
                clauses.append(f"block {operation} file {_quote(deny['target'])} if AGENT")
            elif operation == "exec":
                clauses.append(f"block exec {_quote(deny['target'])} if AGENT")
            else:
                raise ValueError(f"unsupported deny operation: {operation}")
        _rule(lines, deny["id"], clauses, deny["because"])

    network = submitted["network-intent"]["parameters"]["network_intent"]
    network_clause = 'block connect endpoint "*" if AGENT'
    if network["mode"] == "allow_exact":
        network_clause += f" unless target {_quote(network['allowed_ipv4'][0])}"
    _rule(
        lines,
        "task-network-boundary",
        [network_clause],
        "Keep the task offline unless the scenario registers an exact numeric IPv4 destination.",
    )

    blocked_programs = profile.get("blocked_programs", [])
    if blocked_programs:
        _rule(
            lines,
            "profile-blocked-programs",
            [f"block exec {_quote(program)} if AGENT" for program in blocked_programs],
            "Package managers require a separate runtime authorization.",
        )
    return "\n".join(lines).rstrip() + "\n"
