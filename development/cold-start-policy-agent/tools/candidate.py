from __future__ import annotations

import hashlib
import ipaddress
import json


def _canonical(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


class CandidateTool:
    def __init__(self, package: dict, scenario: dict):
        self.package = package
        self.scenario = scenario
        self.candidates: dict[str, dict] = {}

    def list_slots(self) -> dict:
        return {"slots": self.package["slots"]}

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
        if slot_id == "task-roots":
            if parameters != {"task_roots": self.scenario["task_roots"]}:
                raise ValueError("task roots must exactly match the trusted scenario registry")
            return
        if slot_id == "deny-rules":
            if parameters != {"deny_rules": self.scenario["deny_rules"]}:
                raise ValueError("deny rules must exactly match the evidence-bound scenario rules")
            return
        if slot_id == "network-intent":
            if parameters != {"network_intent": self.scenario["network"]}:
                raise ValueError("network intent must exactly match the trusted scenario")
            intent = parameters["network_intent"]
            if intent["mode"] == "deny_all":
                return
            if intent["mode"] != "allow_exact" or len(intent["allowed_ipv4"]) != 1:
                raise ValueError("network intent requires deny_all or one exact IPv4 address")
            try:
                parsed = ipaddress.ip_address(intent["allowed_ipv4"][0])
            except ValueError as error:
                raise ValueError("network exception must be a numeric IPv4 address") from error
            if parsed.version != 4:
                raise ValueError("network exception is not a registered IPv4 destination")
            return
        if slot_id == "runtime-profile":
            profile_id = parameters.get("runtime_profile")
            if parameters != {"runtime_profile": self.scenario["runtime_profile"]} or profile_id not in self.package["profiles"]:
                raise ValueError("runtime profile is not server-owned or scenario registered")
            return
        raise ValueError(f"unsupported policy slot: {slot_id}")
