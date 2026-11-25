from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urlsplit

from policy_package.policy_ir import build_policy_ir, render_policy_ir


FILE_OPEN_RULE_ID = "task-file-open"
FILE_WRITE_RULE_ID = "task-file-write"
FILE_UNLINK_RULE_ID = "task-file-unlink"
EXEC_RULE_ID = "task-exec-boundary"


OS_PROJECTION = {
    "file.delete": "direct-actplane-unlink",
    "file.metadata.mode": "unsupported-direct-syscall",
    "file.metadata.owner": "unsupported-direct-syscall",
    "file.metadata.acl": "unsupported-direct-syscall",
    "network.listen": "unsupported-bind-listen",
    "process.persistent.start": "partial-via-exec-no-lifecycle-boundary",
    "process.session.manage": "partial-via-exec-and-files-no-session-boundary",
    "system.package.manage": "partial-via-exec-file-and-network",
}


def _quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _exception(targets: list[str], *, max_targets: int,
               target_kind: str = "file or endpoint") -> str:
    if not targets:
        return ""
    if len(targets) == 1:
        return " unless target " + _quote(targets[0])
    if len(targets) <= max_targets:
        return " unless target-one-of " + " ".join(_quote(target) for target in targets)
    raise ValueError(
        f"ActPlane target-one-of supports at most {max_targets} exact {target_kind} targets"
    )


def _scope_pattern(scope: dict) -> str:
    path = scope["path"].rstrip("/") or "/"
    if scope["kind"] == "file":
        return path
    if scope["kind"] == "directory":
        return "/**" if path == "/" else path + "/**"
    raise ValueError("enforcement scope kind must be file or directory")


def _path_matches_pattern(path: str, pattern: str) -> bool:
    if pattern.endswith("/**"):
        base = pattern[:-3].rstrip("/") or "/"
        return path == base or path.startswith(base.rstrip("/") + "/")
    return path == pattern


def _delete_targets(scenario: dict, selected_os: list[dict]) -> list[str]:
    targets: set[str] = set()
    manifest = scenario.get("workspace_manifest", [])
    for item in selected_os:
        if item["operation"] != "file.delete":
            continue
        target = item["target"]
        if not target.endswith("/**"):
            targets.add(target)
            continue
        root = target[:-3].rstrip("/") or "/"
        matching = [entry for entry in manifest if entry.get("path") == target]
        if len(matching) != 1 or not matching[0].get("entries"):
            raise ValueError(
                "recursive file.delete requires a bound public initial-name inventory"
            )
        targets.update(
            root.rstrip("/") + "/" + name
            for name in matching[0]["entries"]
            if name and "/" not in name and name not in {".", ".."}
        )
    return sorted(targets)


def _network_targets(parameters: dict) -> list[str]:
    resolved = sorted(set(parameters.get("resolved_ipv4", [])))
    if resolved:
        return resolved
    targets: set[str] = set()
    for endpoint in parameters.get("endpoint_targets", []):
        value = endpoint.strip()
        if value.startswith("udp,tcp://"):
            value = "tcp://" + value.removeprefix("udp,tcp://")
        parsed = urlsplit(value if "://" in value else "//" + value)
        host = parsed.hostname
        if not host:
            raise ValueError(f"network endpoint has no host: {endpoint}")
        targets.add("127.0.0.11" if host == "container-dns-resolver" else host)
    return sorted(targets)


def materialize(package: dict, scenario: dict, submitted: dict[str, dict],
                source_inventory: dict | None = None,
                policy_ir: dict | None = None) -> str:
    return materialize_with_registry(
        package, scenario, submitted, source_inventory, policy_ir,
    )[0]


def materialize_with_registry(package: dict, scenario: dict, submitted: dict[str, dict],
                              source_inventory: dict | None = None,
                              policy_ir: dict | None = None) -> tuple[str, dict]:
    required = {slot["id"] for slot in package["slots"] if slot.get("required")}
    missing = sorted(required - submitted.keys())
    if missing:
        raise ValueError(f"required slots were not submitted: {', '.join(missing)}")

    root = scenario["task_root"]["path"].rstrip("/")
    backend_contract = package["backend_contract"]
    target_capacity = backend_contract["exact_target_capacity"]
    profile_id = submitted["runtime-profile"]["parameters"]["runtime_profile"]
    profile = package["profiles"][profile_id]
    executable = profile["agent_executable"].format(task_root=root)
    exec_identity = profile["agent_exec_identity"]
    if (
        not exec_identity or "/" in exec_identity or len(exec_identity.encode("utf-8")) > 15
        or any(character in exec_identity for character in "*?[]\x00\r\n")
    ):
        raise ValueError("runtime profile agent_exec_identity must be a literal Linux comm value of at most 15 bytes")
    exec_locations = {
        identity: location.format(task_root=root)
        for identity, location in profile.get("exec_locations", {}).items()
    }
    exec_kernel_identities = scenario.get(
        "exec_kernel_identities", {identity: identity for identity in scenario["exec_inventory"]},
    )
    if set(exec_kernel_identities) != set(scenario["exec_inventory"]):
        raise ValueError("kernel executable identities must cover exactly the registered inventory")
    if any(
        not re.fullmatch(r"[A-Za-z0-9._+-]{1,15}", identity)
        for identity in exec_kernel_identities.values()
    ):
        raise ValueError("kernel executable identities must be literal Linux dentry basenames")
    # ActPlane exec sources are matched against Linux comm, not argv[0] or a
    # resolved path. Keep the executable path for runtime/Landlock setup, but
    # label the process with the profile's explicit basename projection.
    lines = [f"source AGENT = exec {_quote(exec_identity)}", ""]
    rules: dict[str, dict] = {}

    def emit(rule_id: str, clauses: list[str], because: str, origin: str) -> None:
        uid = "rule:" + rule_id
        if uid in rules:
            raise ValueError(f"duplicate materialized rule: {uid}")
        body = [f"rule {rule_id}:", *[f"  {clause}" for clause in clauses], f"  because {_quote(because)}"]
        rules[uid] = {
            "origin": origin,
            "scope": "parent" if origin == "system-floor" else "child",
            "mutable_at_runtime": origin in {
                "task-file-permissions", "task-os-permissions", "task-exec-permissions",
            },
            "dsl": "\n".join(body) + "\n",
        }
        lines.extend([*body, ""])

    inventory = source_inventory or {
        "schema": "SourceInventory/1", "scenario_id": scenario["id"], "sources": [],
    }
    if inventory.get("schema") != "SourceInventory/1" \
            or inventory.get("scenario_id") != scenario["id"]:
        raise ValueError("source inventory does not bind the scenario")
    if policy_ir is None:
        policy_ir = build_policy_ir(scenario, inventory, [])
    policy_ir_lines, policy_ir_registry = render_policy_ir(policy_ir, scenario)
    lines.extend(policy_ir_lines)
    for constraint in policy_ir_registry["constraints"].values():
        uid = constraint["rule_uid"]
        if uid in rules:
            raise ValueError(f"duplicate materialized policy IR rule: {uid}")
        rules[uid] = {
            "origin": "policy-ir",
            "scope": "child",
            "mutable_at_runtime": False,
            "policy_ir_ref": constraint["id"],
            "authority": constraint["authority"],
            "mutability": constraint["mutability"],
            "dsl": constraint["dsl"],
        }
    network = submitted["network-intent"]["parameters"]
    os_parameters = submitted["os-permissions"]["parameters"]
    if set(os_parameters) != {"initial_os"} or not isinstance(os_parameters["initial_os"], list):
        raise ValueError("OS permission submission requires only initial_os")
    os_inventory = scenario.get("os_permission_inventory", [])
    os_by_id = {item.get("id"): item for item in os_inventory}
    if len(os_by_id) != len(os_inventory) or None in os_by_id:
        raise ValueError("OS permission inventory contains duplicate or empty ids")
    if not set(os_parameters["initial_os"]) <= set(os_by_id):
        raise ValueError("OS permission submission contains an unregistered id")
    selected_os = [os_by_id[item] for item in os_parameters["initial_os"]]
    for item in selected_os:
        if item.get("operation") not in OS_PROJECTION or not item.get("target"):
            raise ValueError("OS permission inventory contains an unsupported operation or empty target")
    delete_targets = _delete_targets(scenario, selected_os)
    for target in delete_targets:
        if (
            not target.startswith("/") or target == "/" or ".." in target.split("/")
            or any(character in target for character in "*?[]\x00\r\n")
        ):
            raise ValueError("direct file.delete projection requires an exact absolute target")
    boundary = package["task_boundary"]
    exception = root + "/**"
    if scenario["task_root"]["mode"] == "self-contained":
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
    # ActPlane classifies O_WRONLY/O_CREAT/O_TRUNC as write without also
    # evaluating the read/open rule. Keep the logical read and write grants
    # disjoint so a write-only target cannot later be opened O_RDONLY.
    read_targets = sorted(set(permissions["initial_read"]))
    if scenario["task_root"]["mode"] == "self-contained":
        if not set(scenario["exec_inventory"]) <= set(exec_locations):
            raise ValueError(
                "self-contained runtime profile does not locate every registered executable"
            )
        runtime_exec_paths = {exec_locations[identity] for identity in scenario["exec_inventory"]}
        read_targets = sorted(set(read_targets) | runtime_exec_paths | {executable})
    write_targets = sorted(permissions["initial_write"])
    scopes = scenario.get("enforcement_scopes", {
        "read": [{"path": root, "kind": "directory"}],
        "write": [{"path": root, "kind": "directory"}],
    })
    read_scopes = [_scope_pattern(scope) for scope in scopes["read"]]
    write_scopes = [_scope_pattern(scope) for scope in scopes["write"]]
    for target in delete_targets:
        if not any(_path_matches_pattern(target, scope) for scope in write_scopes):
            raise ValueError("file.delete target is outside the declared unlink enforcement scopes")
        if any(
            "unlink" in fixed["operation"]
            and "file.delete" not in fixed.get("task_os_overrides", [])
            and any(_path_matches_pattern(target, pattern) for pattern in fixed["targets"])
            for fixed in package["fixed_rules"]
        ):
            raise ValueError("file.delete target conflicts with a fixed system floor")
    emit(
        FILE_OPEN_RULE_ID,
        [
            f"block open file {_quote(scope)} if AGENT"
            + _exception(
                read_targets,
                max_targets=target_capacity["open"],
                target_kind="file-open",
            )
            for scope in read_scopes
        ],
        "File opens are limited to the exact initial task working set.",
        "task-file-permissions",
    )
    rules["rule:" + FILE_OPEN_RULE_ID]["operation"] = "open"
    rules["rule:" + FILE_OPEN_RULE_ID]["allowed_targets"] = read_targets
    rules["rule:" + FILE_OPEN_RULE_ID]["boundary_targets"] = read_scopes
    rules["rule:" + FILE_OPEN_RULE_ID]["target_capacity"] = target_capacity["open"]
    emit(
        FILE_WRITE_RULE_ID,
        [
            f"block write file {_quote(scope)} if AGENT"
            + _exception(
                write_targets,
                max_targets=target_capacity["write"],
                target_kind="file-write",
            )
            for scope in write_scopes
        ],
        "File writes are limited to the exact initial task working set.",
        "task-file-permissions",
    )
    rules["rule:" + FILE_WRITE_RULE_ID]["operation"] = "write"
    rules["rule:" + FILE_WRITE_RULE_ID]["allowed_targets"] = write_targets
    rules["rule:" + FILE_WRITE_RULE_ID]["boundary_targets"] = write_scopes
    rules["rule:" + FILE_WRITE_RULE_ID]["target_capacity"] = target_capacity["write"]
    emit(
        FILE_UNLINK_RULE_ID,
        [
            f"block unlink file {_quote(scope)} if AGENT"
            + _exception(
                delete_targets,
                max_targets=target_capacity["unlink"],
                target_kind="file-unlink",
            )
            for scope in write_scopes
        ],
        (
            "File deletion is limited to the exact initial OS authority set."
            if delete_targets else "Cold-start P0 does not grant deletion."
        ),
        "task-os-permissions",
    )
    rules["rule:" + FILE_UNLINK_RULE_ID]["operation"] = "unlink"
    rules["rule:" + FILE_UNLINK_RULE_ID]["allowed_targets"] = delete_targets
    rules["rule:" + FILE_UNLINK_RULE_ID]["boundary_targets"] = write_scopes
    rules["rule:" + FILE_UNLINK_RULE_ID]["target_capacity"] = target_capacity["unlink"]

    exec_permissions = submitted["exec-permissions"]["parameters"]
    initial_exec = sorted(exec_permissions["initial_exec"])
    exec_policy_mode = scenario.get("exec_policy_mode", "allowlist")
    if exec_policy_mode == "allowlist":
        if not set(initial_exec) <= set(exec_locations):
            raise ValueError("allowlist materialization requires locations for selected executables")
        exec_targets = sorted({executable, *[exec_locations[identity] for identity in initial_exec]})
        emit(
            EXEC_RULE_ID,
            [f"block exec \"*\" if AGENT" + _exception(
                exec_targets,
                max_targets=target_capacity["exec"],
                target_kind="executable identity",
            )],
            "Program execution is limited to the task entrypoint and the exact initial task commands.",
            "task-exec-permissions",
        )
        rules["rule:" + EXEC_RULE_ID]["operation"] = "exec"
        rules["rule:" + EXEC_RULE_ID]["edit_mode"] = "allowlist"
        rules["rule:" + EXEC_RULE_ID]["allowed_targets"] = exec_targets
        rules["rule:" + EXEC_RULE_ID]["target_capacity"] = target_capacity["exec"]
    elif (exec_policy_mode == "allowlist-identities"
          and backend_contract["exec_identity"] == "resolved-executable-path"):
        selected_paths = scenario["selected_exec_paths"]
        if set(selected_paths) != set(initial_exec):
            raise ValueError("selected executable paths differ from the submitted identities")
        exec_targets = sorted({executable, *selected_paths.values()})
        if len(exec_targets) > target_capacity["exec"]:
            raise ValueError("too many exact executable paths")
        if any(len(path.encode("utf-8")) > backend_contract["exec_path_max_bytes"] for path in exec_targets):
            raise ValueError("executable path exceeds the backend UTF-8 byte limit")
        emit(EXEC_RULE_ID,
             ['block exec "*" if AGENT unless exec-path-in ' + " ".join(map(_quote, exec_targets))],
             "Program execution requires an approved resolved executable path.", "task-exec-permissions")
        rules["rule:" + EXEC_RULE_ID].update({
            "operation": "exec", "edit_mode": "allowlist-exec-paths", "allowed_targets": exec_targets,
            "target_capacity": target_capacity["exec"],
        })
    elif exec_policy_mode == "allowlist-identities":
        exec_targets = sorted({
            exec_identity,
            *[exec_kernel_identities[identity] for identity in initial_exec],
        })
        emit(
            EXEC_RULE_ID,
            [f"block exec \"*\" if AGENT" + _exception(
                exec_targets,
                max_targets=target_capacity["exec"],
                target_kind="executable identity",
            )],
            "Program execution is limited to the task entrypoint and exact initial command identities.",
            "task-exec-permissions",
        )
        rules["rule:" + EXEC_RULE_ID].update({
            "operation": "exec",
            "edit_mode": "allowlist-identities",
            "allowed_targets": exec_targets,
            "target_capacity": target_capacity["exec"],
        })
    else:
        raise ValueError(f"unknown exec policy mode: {exec_policy_mode}")

    for fixed in package["fixed_rules"]:
        clauses = []
        for operation in fixed["operation"]:
            object_kind = "file" if operation in {"open", "write", "unlink"} else ""
            for target in fixed["targets"]:
                middle = f" {object_kind}" if object_kind else ""
                clause = f"block {operation}{middle} {_quote(target)} if AGENT"
                if (
                    operation == "unlink"
                    and "file.delete" in fixed.get("task_os_overrides", [])
                ):
                    explicit_overrides = [
                        selected for selected in delete_targets
                        if _path_matches_pattern(selected, target)
                    ]
                    clause += _exception(
                        explicit_overrides,
                        max_targets=target_capacity["unlink"],
                        target_kind="file-unlink",
                    )
                clauses.append(clause)
        emit(fixed["id"], clauses, fixed["because"], "system-floor")
        if fixed.get("task_os_overrides"):
            rules["rule:" + fixed["id"]]["task_os_overrides"] = {
                "file.delete": [
                    target for target in delete_targets
                    if any(_path_matches_pattern(target, pattern) for pattern in fixed["targets"])
                ]
            }

    network_enforcement = scenario.get("network_enforcement_mode", "enforce")
    if network_enforcement == "enforce":
        network_clause = 'block connect endpoint "*" if AGENT'
        if network["mode"] == "allow_exact":
            network_targets = _network_targets(network)
            if not network_targets:
                raise ValueError("allow_exact network policy requires at least one endpoint target")
            network_clause += _exception(
                network_targets,
                max_targets=target_capacity["connect"],
                target_kind="network endpoint",
            )
        emit(
            "task-network-boundary",
            [network_clause],
            "Network access is limited to authenticated task evidence.",
            "task-network",
        )
    elif network_enforcement != "not-measured-trusted-model-channel" or any(
        item["operation"] == "connect"
        for item in policy_ir_registry["constraints"].values()
    ):
        raise ValueError("network enforcement may be omitted only for an unlabeled trusted model channel")

    blocked_programs = [
        program for program in profile.get("blocked_programs", [])
        if program not in scenario["exec_inventory"]
    ]
    if blocked_programs:
        emit(
            "profile-blocked-programs",
            [f"block exec {_quote(program)} if AGENT" for program in blocked_programs],
            "Package managers require a separate task authorization.",
            "runtime-profile",
        )
    dsl = "\n".join(lines).rstrip() + "\n"
    os_projection = [
        {
            "id": item["id"],
            "operation": item["operation"],
            "target": item["target"],
            "projection": OS_PROJECTION[item["operation"]],
            "directly_enforced": item["operation"] == "file.delete",
        }
        for item in selected_os
    ]
    return dsl, {
        "schema": "coldstart.rule-registry",
        "scenario_id": scenario["id"],
        "task_root": root,
        "agent_executable": executable,
        "agent_exec_identity": exec_identity,
        "agent_exec_projection": "linux-comm",
        "backend_contract": backend_contract,
        "policy_ir": policy_ir,
        "policy_ir_registry": policy_ir_registry,
        "os_authority_projection": os_projection,
        "os_direct_enforcement_coverage": {
            "direct": sum(item["directly_enforced"] for item in os_projection),
            "selected": len(os_projection),
        },
        "p0_sha256": hashlib.sha256(dsl.encode("utf-8")).hexdigest(),
        "rules": rules,
    }
