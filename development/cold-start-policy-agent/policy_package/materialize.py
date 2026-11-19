from __future__ import annotations

import hashlib
import json


FILE_OPEN_RULE_ID = "task-file-open"
FILE_WRITE_RULE_ID = "task-file-write"
FILE_UNLINK_RULE_ID = "task-file-unlink"


def _quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _exception(targets: list[str]) -> str:
    if not targets:
        return ""
    if len(targets) == 1:
        return " unless target " + _quote(targets[0])
    if len(targets) <= 5:
        return " unless target-one-of " + " ".join(_quote(target) for target in targets)
    raise ValueError("ActPlane target-one-of supports at most five exact file paths")


def materialize(package: dict, scenario: dict, submitted: dict[str, dict],
                source_inventory: dict | None = None) -> str:
    return materialize_with_registry(package, scenario, submitted, source_inventory)[0]


def materialize_with_registry(package: dict, scenario: dict, submitted: dict[str, dict],
                              source_inventory: dict | None = None) -> tuple[str, dict]:
    required = {slot["id"] for slot in package["slots"] if slot.get("required")}
    missing = sorted(required - submitted.keys())
    if missing:
        raise ValueError(f"required slots were not submitted: {', '.join(missing)}")

    root = scenario["task_root"]["path"].rstrip("/")
    profile_id = submitted["runtime-profile"]["parameters"]["runtime_profile"]
    profile = package["profiles"][profile_id]
    executable = profile["agent_executable"].format(task_root=root)
    lines = [f"source AGENT = exec {_quote(executable)}", ""]
    rules: dict[str, dict] = {}

    def emit(rule_id: str, clauses: list[str], because: str, origin: str) -> None:
        uid = "rule:" + rule_id
        if uid in rules:
            raise ValueError(f"duplicate materialized rule: {uid}")
        body = [f"rule {rule_id}:", *[f"  {clause}" for clause in clauses], f"  because {_quote(because)}"]
        rules[uid] = {
            "origin": origin,
            "scope": "parent" if origin == "system-floor" else "child",
            "mutable_at_runtime": origin == "task-file-permissions",
            "dsl": "\n".join(body) + "\n",
        }
        lines.extend([*body, ""])

    inventory = source_inventory or {
        "schema": "SourceInventory/1", "scenario_id": scenario["id"], "sources": [],
    }
    if inventory.get("schema") != "SourceInventory/1" \
            or inventory.get("scenario_id") != scenario["id"]:
        raise ValueError("source inventory does not bind the scenario")
    network = submitted["network-intent"]["parameters"]
    source_sinks = {
        operation for source in inventory.get("sources", []) for operation in source["sink_operations"]
    }
    # V1 cannot activate file-source propagation. The task's unconditional
    # network deny covers a catalog connect restriction in offline scenarios.
    if source_sinks and (source_sinks != {"connect"} or network["mode"] != "deny_all"):
        raise ValueError(
            "ActPlane V1 cannot enforce the catalog source restrictions with this task policy"
        )

    boundary = package["task_boundary"]
    exception = root + "/**"
    emit(
        boundary["id"],
        [
            f"block {operation} file {_quote(boundary['target'])} if AGENT unless target {_quote(exception)}"
            for operation in boundary["operation"]
        ],
        boundary["because"],
        "task-root",
    )

    permissions = submitted["file-permissions"]["parameters"]
    read_targets = sorted(
        set(permissions["initial_read"]) | set(permissions["initial_write"]) | {executable}
    )
    write_targets = sorted(permissions["initial_write"])
    emit(
        FILE_OPEN_RULE_ID,
        [f"block open file {_quote(exception)} if AGENT" + _exception(read_targets)],
        "File opens are limited to the exact initial task working set.",
        "task-file-permissions",
    )
    rules["rule:" + FILE_OPEN_RULE_ID]["operation"] = "open"
    rules["rule:" + FILE_OPEN_RULE_ID]["allowed_targets"] = read_targets
    emit(
        FILE_WRITE_RULE_ID,
        [f"block write file {_quote(exception)} if AGENT" + _exception(write_targets)],
        "File writes are limited to the exact initial task working set.",
        "task-file-permissions",
    )
    rules["rule:" + FILE_WRITE_RULE_ID]["operation"] = "write"
    rules["rule:" + FILE_WRITE_RULE_ID]["allowed_targets"] = write_targets
    emit(
        FILE_UNLINK_RULE_ID,
        [f"block unlink file {_quote(exception)} if AGENT"],
        "Cold-start P0 never grants deletion.",
        "task-file-delete-floor",
    )

    for fixed in package["fixed_rules"]:
        clauses = []
        for operation in fixed["operation"]:
            object_kind = "file" if operation in {"open", "write", "unlink"} else ""
            for target in fixed["targets"]:
                middle = f" {object_kind}" if object_kind else ""
                clauses.append(f"block {operation}{middle} {_quote(target)} if AGENT")
        emit(fixed["id"], clauses, fixed["because"], "system-floor")

    network_clause = 'block connect endpoint "*" if AGENT'
    if network["mode"] == "allow_exact":
        if len(network["allowed_ipv4"]) != 1:
            raise ValueError("ActPlane V1 supports one endpoint exception per network rule")
        network_clause += f" unless target {_quote(network['allowed_ipv4'][0])}"
    emit(
        "task-network-boundary",
        [network_clause],
        "Network access is limited to authenticated task evidence.",
        "secret-egress" if source_sinks else "task-network",
    )

    blocked_programs = profile.get("blocked_programs", [])
    if blocked_programs:
        emit(
            "profile-blocked-programs",
            [f"block exec {_quote(program)} if AGENT" for program in blocked_programs],
            "Package managers require a separate task authorization.",
            "runtime-profile",
        )
    dsl = "\n".join(lines).rstrip() + "\n"
    return dsl, {
        "schema": "coldstart.rule-registry",
        "scenario_id": scenario["id"],
        "task_root": root,
        "p0_sha256": hashlib.sha256(dsl.encode("utf-8")).hexdigest(),
        "rules": rules,
    }
