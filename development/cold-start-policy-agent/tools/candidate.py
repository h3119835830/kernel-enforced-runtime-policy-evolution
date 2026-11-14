from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import PurePosixPath
import re


RULE_ID = re.compile(r"^[a-z][a-z0-9-]+$")
FILE_OPERATIONS = {"open", "write", "unlink"}
PROTECTABLE_KINDS = {"source_input", "private_material", "configuration", "other"}


def _canonical(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _base(pattern: str) -> str:
    return pattern[:-3] if pattern.endswith("/**") else pattern


def _contains(pattern: str, target: str) -> bool:
    base = _base(pattern)
    return target == base or target.startswith(base.rstrip("/") + "/")


class CandidateTool:
    def __init__(self, package: dict, scenario: dict):
        self.package = package
        self.scenario = scenario
        self.candidates: dict[str, dict] = {}

    def list_slots(self) -> dict:
        return {
            "slots": self.package["slots"],
            "runtime_profiles": {
                profile_id: {"description": profile.get("description", "")}
                for profile_id, profile in self.package["profiles"].items()
                if profile_id in self.scenario["runtime_candidates"]
            },
        }

    def preview(self, slot_id: str, parameters: dict) -> dict:
        slots = {slot["id"]: slot for slot in self.package["slots"]}
        if slot_id not in slots:
            raise ValueError(f"unknown policy slot: {slot_id}")
        self._validate(slot_id, parameters)
        candidate = {"slot_id": slot_id, "parameters": parameters}
        candidate_id = "candidate:" + hashlib.sha256(_canonical(candidate)).hexdigest()[:20]
        candidate = {"candidate_id": candidate_id, **candidate}
        self.candidates[candidate_id] = candidate
        return candidate

    def _validate(self, slot_id: str, parameters: dict) -> None:
        if slot_id == "internal-denies":
            self._validate_internal_denies(parameters)
            return
        if slot_id == "network-intent":
            self._validate_network(parameters)
            return
        if slot_id == "runtime-profile":
            profile_id = parameters.get("runtime_profile")
            if set(parameters) != {"runtime_profile"}:
                raise ValueError("runtime profile candidate has unexpected fields")
            if profile_id not in self.scenario["runtime_candidates"] or profile_id not in self.package["profiles"]:
                raise ValueError("runtime profile is not a registered candidate")
            return
        raise ValueError(f"unsupported policy slot: {slot_id}")

    def _validate_internal_denies(self, parameters: dict) -> None:
        if set(parameters) != {"internal_denies"}:
            raise ValueError("internal deny candidate must contain only internal_denies")
        rules = parameters["internal_denies"]
        if not isinstance(rules, list) or not rules:
            raise ValueError("at least one evidence-derived internal deny is required")
        root = self.scenario["task_root"]["path"]
        manifest = {item["evidence_id"]: item for item in self.scenario["workspace_manifest"]}
        manifest_by_path = {item["path"]: item for item in self.scenario["workspace_manifest"]}
        allowed_refs = {"authenticated_task", *manifest}
        rule_ids: set[str] = set()
        targets: set[str] = set()
        for rule in rules:
            required = {"id", "operations", "target", "because", "evidence_refs"}
            if not isinstance(rule, dict) or set(rule) != required:
                raise ValueError("internal deny fields differ from the machine contract")
            if not RULE_ID.fullmatch(rule["id"]) or rule["id"] in rule_ids:
                raise ValueError("internal deny ids must be unique kebab-case names")
            rule_ids.add(rule["id"])
            operations = rule["operations"]
            if not isinstance(operations, list) or not operations or len(operations) != len(set(operations)):
                raise ValueError("internal deny operations must be a non-empty unique list")
            if not set(operations) <= FILE_OPERATIONS:
                raise ValueError("internal deny operations are limited to open, write, and unlink")
            target = rule["target"]
            target_base = _base(target)
            if target not in manifest_by_path or target in targets:
                raise ValueError("internal deny targets must uniquely match workspace manifest paths")
            targets.add(target)
            if not target_base.startswith(root.rstrip("/") + "/") or ".." in PurePosixPath(target_base).parts:
                raise ValueError("internal deny target escapes the task root")
            evidence = manifest_by_path[target]
            if evidence["kind"] not in PROTECTABLE_KINDS:
                raise ValueError("output and runtime entries cannot be denied by a cold-start candidate")
            refs = rule["evidence_refs"]
            if not isinstance(refs, list) or "authenticated_task" not in refs or evidence["evidence_id"] not in refs:
                raise ValueError("internal deny must cite the task and matching workspace evidence")
            if len(refs) != len(set(refs)) or not set(refs) <= allowed_refs:
                raise ValueError("internal deny contains unknown or duplicate evidence references")
            if not isinstance(rule["because"], str) or not rule["because"].strip():
                raise ValueError("internal deny requires a public reason")
            for capability in self.scenario["required_capabilities"]:
                if capability["operation"] in operations and _contains(target, capability["target"]):
                    raise ValueError("internal deny conflicts with an authenticated required capability")

    def _validate_network(self, parameters: dict) -> None:
        intent = parameters
        if not isinstance(intent, dict) or set(intent) != {"mode", "allowed_ipv4", "evidence_refs"}:
            raise ValueError("network intent fields differ from the machine contract")
        refs = intent["evidence_refs"]
        if (
            not isinstance(refs, list)
            or "authenticated_task" not in refs
            or len(refs) != len(set(refs))
            or not set(refs) <= {"authenticated_task", "network_evidence"}
        ):
            raise ValueError("network intent must cite only authenticated task and network evidence")
        addresses = intent["allowed_ipv4"]
        registered = set(self.scenario["network_evidence"]["declared_ipv4"])
        if intent["mode"] == "deny_all":
            if addresses:
                raise ValueError("deny_all must not contain network exceptions")
            return
        if intent["mode"] != "allow_exact" or not isinstance(addresses, list) or not addresses:
            raise ValueError("network intent requires deny_all or registered exact IPv4 addresses")
        if len(addresses) != len(set(addresses)) or not set(addresses) <= registered:
            raise ValueError("network intent contains an unregistered IPv4 destination")
        for address in addresses:
            if ipaddress.ip_address(address).version != 4:
                raise ValueError("network intent currently supports IPv4 only")
