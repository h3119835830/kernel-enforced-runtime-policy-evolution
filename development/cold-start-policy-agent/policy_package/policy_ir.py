from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re
from pathlib import PurePosixPath
from urllib.parse import urlsplit


LABEL_RE = re.compile(r"[A-Z][A-Z0-9_]{0,31}")
LITERAL_EXEC_RE = re.compile(r"[A-Za-z0-9._+-]{1,127}")
FILE_OPERATIONS = {"open", "write", "unlink"}
OPERATIONS = FILE_OPERATIONS | {"exec", "connect"}
EFFECTS = {"block", "kill", "notify"}
SOURCE_KINDS = {"file", "exec", "endpoint"}
TRANSFORM_KINDS = {"declassify", "endorse"}
PATTERN_CHARACTERS = "*?[]\x00\r\n"
MAX_POLICY_IR_DECLARATIONS = 64


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _task_binding(scenario: dict) -> dict:
    return {
        "scenario_id": scenario["id"],
        "task_sha256": hashlib.sha256(
            scenario["authenticated_task"].encode("utf-8")
        ).hexdigest(),
        "task_root": scenario["task_root"]["path"],
    }


def _workspace_paths(scenario: dict) -> tuple[set[str], set[str]]:
    files: set[str] = set()
    patterns: set[str] = {scenario["task_root"]["path"].rstrip("/") + "/**"}
    for item in scenario["workspace_manifest"]:
        path = item["path"]
        if path.endswith("/**"):
            base = PurePosixPath(path[:-3])
            patterns.add(path)
            for entry in item.get("entries", []):
                files.add(str(base / PurePosixPath(entry)))
        elif item.get("kind") == "directory_input":
            patterns.add(path.rstrip("/") + "/**")
        else:
            files.add(path)
    return files, patterns


def _bounded_file_target(target: str, scenario: dict, *, allow_pattern: bool) -> None:
    if not isinstance(target, str) or not target.startswith("/") or "\x00" in target:
        raise ValueError("policy IR file target must be an absolute POSIX path")
    files, patterns = _workspace_paths(scenario)
    if target in files:
        return
    if allow_pattern and target in patterns:
        return
    raise ValueError("policy IR file target is outside the registered workspace evidence")


def _endpoint_host(value: str) -> str:
    if value == "*":
        return value
    parsed = urlsplit(value if "://" in value else "//" + value)
    if parsed.hostname:
        return parsed.hostname
    try:
        ipaddress.ip_address(value)
    except ValueError as failure:
        raise ValueError("policy IR endpoint target is not a registered host") from failure
    return value


def _registered_endpoint_hosts(scenario: dict) -> set[str]:
    hosts = set()
    for item in scenario["network_evidence"].get("endpoint_candidates", []):
        hosts.add(_endpoint_host(item["target"]))
        hosts.update(item.get("resolved_ipv4", []))
    return hosts


def _validate_label(label: object) -> str:
    if not isinstance(label, str) or LABEL_RE.fullmatch(label) is None:
        raise ValueError("policy IR labels must be uppercase identifiers of at most 32 characters")
    return label


def _validate_exec_target(target: object, scenario: dict, *, allow_any: bool) -> str:
    if target == "*" and allow_any:
        return target
    if not isinstance(target, str) or LITERAL_EXEC_RE.fullmatch(target) is None:
        raise ValueError("policy IR exec target must be an exact registered identity")
    registered = set(scenario["exec_inventory"])
    registered.add(PurePosixPath(scenario["entrypoint"]).name)
    if target not in registered:
        raise ValueError("policy IR exec target is not registered by the scenario")
    return target


def _validate_operation_target(operation: str, target: object, scenario: dict,
                               *, allow_pattern: bool = True) -> str:
    if operation in FILE_OPERATIONS:
        if not isinstance(target, str):
            raise ValueError("policy IR file target must be a string")
        _bounded_file_target(target, scenario, allow_pattern=allow_pattern)
        return target
    if operation == "exec":
        return _validate_exec_target(target, scenario, allow_any=True)
    if operation == "connect":
        if target == "*":
            return target
        if not isinstance(target, str):
            raise ValueError("policy IR endpoint target must be a string")
        host = _endpoint_host(target)
        if host not in _registered_endpoint_hosts(scenario):
            raise ValueError("policy IR endpoint target is not registered by the scenario")
        return host
    raise ValueError("policy IR operation is unsupported")


def _normalize_labels(values: object, field: str) -> list[str]:
    if not isinstance(values, list) or len(values) != len(set(values)):
        raise ValueError(f"{field} must be a unique label list")
    return sorted(_validate_label(value) for value in values)


def _normalize_unless(value: object, operation: str, scenario: dict) -> dict | None:
    if value is None:
        return None
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str):
        raise ValueError("policy IR unless condition must be a typed object")
    kind = value["kind"]
    if kind == "target_one_of":
        if set(value) != {"kind", "targets"}:
            raise ValueError("target_one_of requires only targets")
        targets = value["targets"]
        if (
            not isinstance(targets, list)
            or not 1 <= len(targets) <= 5
            or len(targets) != len(set(targets))
        ):
            raise ValueError("target_one_of requires one to five unique targets")
        return {
            "kind": kind,
            "targets": [
                _validate_operation_target(operation, target, scenario, allow_pattern=False)
                for target in targets
            ],
        }
    if kind == "lineage_includes_exec":
        if set(value) != {"kind", "exec_target"}:
            raise ValueError("lineage condition requires only exec_target")
        return {
            "kind": kind,
            "exec_target": _validate_exec_target(
                value["exec_target"], scenario, allow_any=False
            ),
        }
    if kind == "after_exec":
        if set(value) != {"kind", "exec_target", "exit_code", "since"}:
            raise ValueError("after_exec requires exec_target, exit_code, and since")
        exit_code = value["exit_code"]
        if exit_code is not None and (
            not isinstance(exit_code, int) or not 0 <= exit_code <= 255
        ):
            raise ValueError("after_exec exit_code must be null or an integer from 0 to 255")
        since = value["since"]
        if not isinstance(since, list) or len(since) > 16:
            raise ValueError("after_exec since must contain at most 16 invalidators")
        normalized_since = []
        for event in since:
            if not isinstance(event, dict) or set(event) != {"operation", "target"}:
                raise ValueError("since invalidator requires operation and target")
            event_operation = event["operation"]
            if event_operation not in OPERATIONS:
                raise ValueError("since invalidator operation is unsupported")
            normalized_since.append({
                "operation": event_operation,
                "target": _validate_operation_target(
                    event_operation, event["target"], scenario, allow_pattern=True
                ),
            })
        return {
            "kind": kind,
            "exec_target": _validate_exec_target(
                value["exec_target"], scenario, allow_any=False
            ),
            "exit_code": exit_code,
            "since": normalized_since,
        }
    raise ValueError("policy IR unless condition kind is unsupported")


def normalize_declaration(kind: str, arguments: dict, scenario: dict) -> dict:
    if not isinstance(arguments, dict):
        raise ValueError("policy IR declaration arguments must be an object")
    if kind == "source":
        if set(arguments) != {"label", "source_kind", "target"}:
            raise ValueError("source declaration requires label, source_kind, and target")
        label = _validate_label(arguments["label"])
        if label == "AGENT":
            raise ValueError("AGENT is a host-owned subject source")
        source_kind = arguments["source_kind"]
        if source_kind not in SOURCE_KINDS:
            raise ValueError("policy IR source kind is unsupported")
        target = arguments["target"]
        if source_kind == "file":
            _bounded_file_target(target, scenario, allow_pattern=False)
        elif source_kind == "exec":
            target = _validate_exec_target(target, scenario, allow_any=False)
        else:
            target = _validate_operation_target("connect", target, scenario)
        body = {
            "kind": kind,
            "label": label,
            "source_kind": source_kind,
            "target": target,
            "authority": "agent-candidate-from-authenticated-task",
            "evidence_refs": ["authenticated_task"],
        }
    elif kind == "constraint":
        required = {
            "effect", "operation", "target", "when_all_labels",
            "when_none_labels", "unless",
        }
        if set(arguments) != required:
            raise ValueError("constraint declaration fields differ from the contract")
        effect = arguments["effect"]
        operation = arguments["operation"]
        if effect not in EFFECTS or operation not in OPERATIONS:
            raise ValueError("policy IR constraint effect or operation is unsupported")
        all_labels = _normalize_labels(arguments["when_all_labels"], "when_all_labels")
        none_labels = _normalize_labels(arguments["when_none_labels"], "when_none_labels")
        if not all_labels and not none_labels:
            raise ValueError("policy IR constraint requires at least one subject label")
        if set(all_labels) & set(none_labels):
            raise ValueError("a policy IR label cannot be both required and absent")
        body = {
            "kind": kind,
            "effect": effect,
            "operation": operation,
            "target": _validate_operation_target(operation, arguments["target"], scenario),
            "when": {"all_labels": all_labels, "none_labels": none_labels},
            "unless": _normalize_unless(arguments["unless"], operation, scenario),
            "authority": "agent-candidate-from-authenticated-task",
            "mutability": "task-locked",
            "evidence_refs": ["authenticated_task"],
        }
    elif kind == "transform":
        if set(arguments) != {"transform", "label", "exec_target"}:
            raise ValueError("label transform requires transform, label, and exec_target")
        transform = arguments["transform"]
        if transform not in TRANSFORM_KINDS:
            raise ValueError("policy IR label transform is unsupported")
        exec_target = _validate_exec_target(
            arguments["exec_target"], scenario, allow_any=False
        )
        task_bound = {
            item["identity"] for item in scenario.get("exec_route_bindings", [])
            if item.get("basis") in {
                "authenticated-task-explicit-program",
                "authenticated-task-workflow-route",
            }
        }
        if exec_target not in task_bound:
            raise ValueError("label transforms require an authenticated-task exec binding")
        label = _validate_label(arguments["label"])
        if label == "AGENT":
            raise ValueError("AGENT is a host-owned subject source")
        body = {
            "kind": kind,
            "transform": transform,
            "label": label,
            "exec_target": exec_target,
            "authority": "agent-candidate-from-authenticated-task",
            "evidence_refs": ["authenticated_task"],
        }
    else:
        raise ValueError("policy IR declaration kind is unsupported")
    body["id"] = "policy-ir:" + _digest(body)[:20]
    return body


class PolicyIRBuilder:
    def __init__(self, scenario: dict, source_inventory: dict | None = None):
        self.scenario = scenario
        self.source_inventory = source_inventory or {
            "schema": "SourceInventory/1",
            "scenario_id": scenario["id"],
            "sources": [],
        }
        self.declarations: dict[str, dict] = {}

    def declare(self, kind: str, arguments: dict) -> dict:
        if len(self.declarations) >= MAX_POLICY_IR_DECLARATIONS:
            raise ValueError("policy IR declaration budget is exhausted")
        declaration = normalize_declaration(kind, arguments, self.scenario)
        self.declarations[declaration["id"]] = declaration
        return {
            "accepted": True,
            "declaration_id": declaration["id"],
            "declaration": copy.deepcopy(declaration),
        }

    def finalize(self) -> dict:
        return build_policy_ir(
            self.scenario,
            self.source_inventory,
            list(self.declarations.values()),
        )


def build_policy_ir(scenario: dict, source_inventory: dict,
                    agent_declarations: list[dict]) -> dict:
    if source_inventory.get("schema") != "SourceInventory/1" \
            or source_inventory.get("scenario_id") != scenario["id"]:
        raise ValueError("source inventory does not bind the policy IR scenario")
    sources: dict[str, dict] = {}
    constraints: dict[str, dict] = {}
    transforms: dict[str, dict] = {}
    for item in source_inventory.get("sources", []):
        for label in item["labels"]:
            if label == "AGENT":
                raise ValueError("AGENT is a host-owned subject source")
            source = {
                "kind": "source",
                "label": _validate_label(label),
                "source_kind": "file",
                "target": item["path"],
                "authority": "trusted-source-inventory",
                "evidence_refs": list(item["evidence_refs"]),
                "source_inventory_ref": item["id"],
            }
            source["id"] = "policy-ir:" + _digest(source)[:20]
            sources[source["id"]] = source
            for operation in item["sink_operations"]:
                constraint = {
                    "kind": "constraint",
                    "effect": "block",
                    "operation": operation,
                    "target": "/**" if operation in FILE_OPERATIONS else "*",
                    "when": {"all_labels": [label], "none_labels": []},
                    "unless": None,
                    "authority": "trusted-source-inventory",
                    "mutability": "task-locked",
                    "evidence_refs": list(item["evidence_refs"]),
                }
                constraint["id"] = "policy-ir:" + _digest(constraint)[:20]
                constraints[constraint["id"]] = constraint
    for declaration in agent_declarations:
        if declaration["kind"] == "source":
            arguments = {
                "label": declaration["label"],
                "source_kind": declaration["source_kind"],
                "target": declaration["target"],
            }
        elif declaration["kind"] == "constraint":
            arguments = {
                "effect": declaration["effect"],
                "operation": declaration["operation"],
                "target": declaration["target"],
                "when_all_labels": declaration["when"]["all_labels"],
                "when_none_labels": declaration["when"]["none_labels"],
                "unless": declaration["unless"],
            }
        elif declaration["kind"] == "transform":
            arguments = {
                "transform": declaration["transform"],
                "label": declaration["label"],
                "exec_target": declaration["exec_target"],
            }
        else:
            raise ValueError("policy IR declaration kind is unsupported")
        normalized = normalize_declaration(
            declaration["kind"],
            arguments,
            scenario,
        )
        if normalized != declaration:
            raise ValueError("policy IR declaration changed after preview")
        destination = {
            "source": sources,
            "constraint": constraints,
            "transform": transforms,
        }[declaration["kind"]]
        destination[declaration["id"]] = copy.deepcopy(declaration)
    policy_ir = {
        "schema": "coldstart.policy-ir/1",
        "binding": _task_binding(scenario),
        "sources": [sources[key] for key in sorted(sources)],
        "constraints": [constraints[key] for key in sorted(constraints)],
        "transforms": [transforms[key] for key in sorted(transforms)],
    }
    validate_policy_ir(policy_ir, scenario)
    return policy_ir


def validate_policy_ir(policy_ir: dict, scenario: dict) -> dict:
    if not isinstance(policy_ir, dict) or set(policy_ir) != {
        "schema", "binding", "sources", "constraints", "transforms",
    } or policy_ir.get("schema") != "coldstart.policy-ir/1":
        raise ValueError("policy IR identity or fields differ from the contract")
    if policy_ir["binding"] != _task_binding(scenario):
        raise ValueError("policy IR is stale or bound to another task")
    if any(
        not isinstance(policy_ir[field], list)
        for field in ("sources", "constraints", "transforms")
    ):
        raise ValueError("policy IR declaration collections must be lists")
    declarations = [
        *policy_ir["sources"], *policy_ir["constraints"], *policy_ir["transforms"],
    ]
    if len(declarations) > MAX_POLICY_IR_DECLARATIONS + 128:
        raise ValueError("policy IR exceeds the bounded declaration budget")
    if any(not isinstance(item, dict) for item in declarations):
        raise ValueError("policy IR declarations must be objects")
    ids = [item.get("id") for item in declarations]
    if (
        any(not isinstance(item, str) for item in ids)
        or len(ids) != len(set(ids))
    ):
        raise ValueError("policy IR declarations require unique stable ids")
    trusted_sources: set[tuple[str, tuple[str, ...]]] = set()
    for source in policy_ir["sources"]:
        authority = source.get("authority")
        if authority == "agent-candidate-from-authenticated-task":
            normalized = normalize_declaration("source", {
                "label": source.get("label"),
                "source_kind": source.get("source_kind"),
                "target": source.get("target"),
            }, scenario)
            if source != normalized:
                raise ValueError("agent policy IR source differs from its normalized declaration")
            continue
        required = {
            "id", "kind", "label", "source_kind", "target", "authority",
            "evidence_refs", "source_inventory_ref",
        }
        if set(source) != required or authority != "trusted-source-inventory":
            raise ValueError("trusted policy IR source fields differ from the contract")
        label = _validate_label(source["label"])
        if label == "AGENT":
            raise ValueError("AGENT is a host-owned subject source")
        if source["kind"] != "source" or source["source_kind"] != "file":
            raise ValueError("trusted policy IR inventory sources must be exact files")
        _bounded_file_target(source["target"], scenario, allow_pattern=False)
        evidence = source["evidence_refs"]
        if (
            not isinstance(evidence, list) or not evidence
            or len(evidence) != len(set(evidence))
            or any(not isinstance(item, str) or not item for item in evidence)
            or not isinstance(source["source_inventory_ref"], str)
            or not source["source_inventory_ref"]
        ):
            raise ValueError("trusted policy IR source evidence is invalid")
        body = {key: copy.deepcopy(value) for key, value in source.items() if key != "id"}
        if source["id"] != "policy-ir:" + _digest(body)[:20]:
            raise ValueError("trusted policy IR source id does not match its contents")
        trusted_sources.add((label, tuple(evidence)))

    for constraint in policy_ir["constraints"]:
        authority = constraint.get("authority")
        if authority == "agent-candidate-from-authenticated-task":
            normalized = normalize_declaration("constraint", {
                "effect": constraint.get("effect"),
                "operation": constraint.get("operation"),
                "target": constraint.get("target"),
                "when_all_labels": (constraint.get("when") or {}).get("all_labels"),
                "when_none_labels": (constraint.get("when") or {}).get("none_labels"),
                "unless": constraint.get("unless"),
            }, scenario)
            if constraint != normalized:
                raise ValueError("agent policy IR constraint differs from its normalized declaration")
            continue
        required = {
            "id", "kind", "effect", "operation", "target", "when", "unless",
            "authority", "mutability", "evidence_refs",
        }
        if set(constraint) != required or authority != "trusted-source-inventory":
            raise ValueError("trusted policy IR constraint fields differ from the contract")
        operation = constraint["operation"]
        condition = constraint["when"]
        evidence = constraint["evidence_refs"]
        if (
            constraint["kind"] != "constraint"
            or constraint["effect"] != "block"
            or operation not in OPERATIONS
            or constraint["target"] != ("/**" if operation in FILE_OPERATIONS else "*")
            or not isinstance(condition, dict)
            or set(condition) != {"all_labels", "none_labels"}
            or not isinstance(condition["all_labels"], list)
            or not isinstance(condition["none_labels"], list)
            or len(condition["all_labels"]) != 1
            or condition["none_labels"] != []
            or constraint["unless"] is not None
            or constraint["mutability"] != "task-locked"
            or not isinstance(evidence, list)
            or not evidence
            or len(evidence) != len(set(evidence))
            or any(not isinstance(item, str) or not item for item in evidence)
        ):
            raise ValueError("trusted policy IR constraint is not a bounded source sink")
        label = _validate_label(condition["all_labels"][0])
        if (label, tuple(evidence)) not in trusted_sources:
            raise ValueError("trusted policy IR constraint has no matching inventory source")
        body = {
            key: copy.deepcopy(value) for key, value in constraint.items() if key != "id"
        }
        if constraint["id"] != "policy-ir:" + _digest(body)[:20]:
            raise ValueError("trusted policy IR constraint id does not match its contents")

    for transform in policy_ir["transforms"]:
        normalized = normalize_declaration("transform", {
            "transform": transform.get("transform"),
            "label": transform.get("label"),
            "exec_target": transform.get("exec_target"),
        }, scenario)
        if transform != normalized:
            raise ValueError("policy IR transform differs from its normalized declaration")
    known_labels = {"AGENT"}
    known_labels.update(item["label"] for item in policy_ir["sources"])
    known_labels.update(
        item["label"] for item in policy_ir["transforms"]
        if item["transform"] == "endorse"
    )
    for constraint in policy_ir["constraints"]:
        labels = set(constraint["when"]["all_labels"]) | set(
            constraint["when"]["none_labels"]
        )
        if not labels <= known_labels:
            raise ValueError("policy IR constraint references an undeclared label")
    for transform in policy_ir["transforms"]:
        if transform["transform"] == "declassify" and transform["label"] not in known_labels:
            raise ValueError("policy IR cannot declassify an undeclared label")
    return copy.deepcopy(policy_ir)


def _condition_text(condition: dict) -> str:
    terms = [*condition["all_labels"], *[f"not {label}" for label in condition["none_labels"]]]
    return " and ".join(terms) if terms else "true"


def _operation_text(operation: str, target: str) -> str:
    if operation in FILE_OPERATIONS:
        return f"{operation} file {_quote(target)}"
    if operation == "connect":
        return f"connect endpoint {_quote(target)}"
    return f"exec {_quote(target)}"


def _unless_text(value: dict | None) -> str:
    if value is None:
        return ""
    if value["kind"] == "target_one_of":
        targets = value["targets"]
        if len(targets) == 1:
            return " unless target " + _quote(targets[0])
        return " unless target-one-of " + " ".join(_quote(target) for target in targets)
    if value["kind"] == "lineage_includes_exec":
        return " unless lineage-includes exec " + _quote(value["exec_target"])
    if value["kind"] == "after_exec":
        text = " unless after exec " + _quote(value["exec_target"])
        if value["exit_code"] is not None:
            text += " exits " + str(value["exit_code"])
        if value["since"]:
            text += " since " + " or ".join(
                event["operation"] + " " + _quote(event["target"])
                for event in value["since"]
            )
        return text
    raise ValueError("policy IR unless condition kind is unsupported")


def render_policy_ir(policy_ir: dict, scenario: dict) -> tuple[list[str], dict]:
    policy_ir = validate_policy_ir(policy_ir, scenario)
    lines: list[str] = []
    registry = {"sources": {}, "constraints": {}, "transforms": {}}
    for source in policy_ir["sources"]:
        lines.append(
            f"source {source['label']} = {source['source_kind']} {_quote(source['target'])}"
        )
        registry["sources"][source["id"]] = copy.deepcopy(source)
    if policy_ir["sources"]:
        lines.append("")
    for constraint in policy_ir["constraints"]:
        rule_id = "task-ir-" + constraint["id"].split(":", 1)[1]
        clause = (
            f"  {constraint['effect']} "
            + _operation_text(constraint["operation"], constraint["target"])
            + " if " + _condition_text(constraint["when"])
            + _unless_text(constraint["unless"])
        )
        because = (
            "Trusted source provenance constrains this sink."
            if constraint["authority"] == "trusted-source-inventory"
            else "The authenticated task declared this cross-event constraint."
        )
        body = [f"rule {rule_id}:", clause, f"  because {_quote(because)}"]
        lines.extend([*body, ""])
        registry["constraints"][constraint["id"]] = {
            **copy.deepcopy(constraint),
            "rule_uid": "rule:" + rule_id,
            "dsl": "\n".join(body) + "\n",
        }
    for transform in policy_ir["transforms"]:
        lines.append(
            f"{transform['transform']} {transform['label']} by exec "
            + _quote(transform["exec_target"])
        )
        registry["transforms"][transform["id"]] = copy.deepcopy(transform)
    if policy_ir["transforms"]:
        lines.append("")
    return lines, registry
