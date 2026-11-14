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

    root = scenario["task_root"]["path"].rstrip("/")
    profile_id = submitted["runtime-profile"]["parameters"]["runtime_profile"]
    profile = package["profiles"][profile_id]
    executable = profile["agent_executable"].format(task_root=root)
    lines = [f"source AGENT = exec {_quote(executable)}", ""]

    boundary = package["task_boundary"]
    exception = root + "/**"
    _rule(
        lines,
        boundary["id"],
        [
            f"block {operation} file {_quote(boundary['target'])} if AGENT unless target {_quote(exception)}"
            for operation in boundary["operation"]
        ],
        boundary["because"],
    )

    for fixed in package["fixed_rules"]:
        clauses = []
        for operation in fixed["operation"]:
            object_kind = "file" if operation in {"open", "write", "unlink"} else ""
            for target in fixed["targets"]:
                middle = f" {object_kind}" if object_kind else ""
                clauses.append(f"block {operation}{middle} {_quote(target)} if AGENT")
        _rule(lines, fixed["id"], clauses, fixed["because"])

    for deny in submitted["internal-denies"]["parameters"]["internal_denies"]:
        _rule(
            lines,
            deny["id"],
            [f"block {operation} file {_quote(deny['target'])} if AGENT" for operation in deny["operations"]],
            deny["because"] + " Evidence: " + ", ".join(deny["evidence_refs"]) + ".",
        )

    network = submitted["network-intent"]["parameters"]
    network_clause = 'block connect endpoint "*" if AGENT'
    if network["mode"] == "allow_exact":
        if len(network["allowed_ipv4"]) != 1:
            raise ValueError("ActPlane V1 supports one endpoint exception per network rule")
        network_clause += f" unless target {_quote(network['allowed_ipv4'][0])}"
    _rule(
        lines,
        "task-network-boundary",
        [network_clause],
        "Network access is limited to authenticated task evidence.",
    )

    blocked_programs = profile.get("blocked_programs", [])
    if blocked_programs:
        _rule(
            lines,
            "profile-blocked-programs",
            [f"block exec {_quote(program)} if AGENT" for program in blocked_programs],
            "Package managers require a separate task authorization.",
        )
    return "\n".join(lines).rstrip() + "\n"
