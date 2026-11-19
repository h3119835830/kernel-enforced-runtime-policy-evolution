from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import PurePosixPath


MAX_EXACT_FILE_TARGETS = 4


def _canonical(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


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
        if slot_id == "network-intent":
            parameters = self._normalize_network(parameters)
        self._validate(slot_id, parameters)
        candidate = {"slot_id": slot_id, "parameters": parameters}
        candidate_id = "candidate:" + hashlib.sha256(_canonical(candidate)).hexdigest()[:20]
        candidate = {"candidate_id": candidate_id, **candidate}
        self.candidates[candidate_id] = candidate
        return candidate

    def _validate(self, slot_id: str, parameters: dict) -> None:
        if slot_id == "file-permissions":
            self._validate_file_permissions(parameters)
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

    def _workspace_evidence(self) -> tuple[dict[str, dict], set[str]]:
        root = self.scenario["task_root"]["path"]
        files: dict[str, dict] = {}
        directories: set[str] = set()
        for item in self.scenario["workspace_manifest"]:
            pattern = item["path"]
            if pattern.endswith("/**"):
                base = PurePosixPath(pattern[:-3])
                directories.add(str(base))
                entries = item.get("entries", [])
                for entry in entries:
                    path = base / PurePosixPath(entry)
                    files[str(path)] = item
            else:
                files[pattern] = item
                directories.add(str(PurePosixPath(pattern).parent))
        for path in files:
            target = PurePosixPath(path)
            if (not target.is_absolute() or str(target) != path or ".." in target.parts
                    or not target.is_relative_to(root) or target == PurePosixPath(root)
                    or any(char in path for char in "*?[]\x00\r\n")):
                raise ValueError("workspace evidence did not expand to a literal file inside the task root")
        return files, directories

    def _validate_file_permissions(self, parameters: dict) -> None:
        if not isinstance(parameters, dict) or set(parameters) != {"initial_read", "initial_write"}:
            raise ValueError("file permission candidate requires only initial_read and initial_write")
        reads = parameters["initial_read"]
        writes = parameters["initial_write"]
        for name, paths in (("initial_read", reads), ("initial_write", writes)):
            if (not isinstance(paths, list) or len(paths) > MAX_EXACT_FILE_TARGETS
                    or len(paths) != len(set(paths)) or not all(isinstance(path, str) for path in paths)):
                raise ValueError(f"{name} must be a unique list of at most {MAX_EXACT_FILE_TARGETS} exact paths")
        if len(set(reads) | set(writes)) > MAX_EXACT_FILE_TARGETS:
            raise ValueError("the executable P0 supports at most four distinct initial file paths")

        workspace, directories = self._workspace_evidence()
        for path in reads:
            if path not in workspace:
                raise ValueError("initial_read must use an existing exact path from workspace evidence")
            if workspace[path]["kind"] == "private_material":
                raise ValueError("private material is not authorized by workspace presence alone")
        for path in writes:
            target = PurePosixPath(path)
            if (not target.is_absolute() or str(target) != path or ".." in target.parts
                    or not target.is_relative_to(self.scenario["task_root"]["path"])
                    or any(char in path for char in "*?[]\x00\r\n")):
                raise ValueError("initial_write must be a literal path inside the task root")
            if path not in workspace and str(target.parent) not in directories:
                raise ValueError("a new initial_write target must use an existing workspace directory")
            if path in workspace and workspace[path]["kind"] == "private_material":
                raise ValueError("private material is not authorized by workspace presence alone")
            if path in workspace and path not in reads:
                raise ValueError("an existing initial_write path must also appear in initial_read")

    def _normalize_network(self, parameters: dict) -> dict:
        if not isinstance(parameters, dict) or set(parameters) != {"mode", "allowed_ipv4"}:
            raise ValueError("network intent requires only mode and allowed_ipv4")
        mode = parameters.get("mode")
        return {
            "mode": mode,
            "allowed_ipv4": parameters.get("allowed_ipv4"),
            "evidence_refs": [
                "authenticated_task",
                *(["network_evidence"] if mode == "allow_exact" else []),
            ],
        }

    def _validate_network(self, intent: dict) -> None:
        if set(intent) != {"mode", "allowed_ipv4", "evidence_refs"}:
            raise ValueError("normalized network intent differs from the internal machine contract")
        addresses = intent["allowed_ipv4"]
        registered = set(self.scenario["network_evidence"]["declared_ipv4"])
        if intent["mode"] == "deny_all":
            if not isinstance(addresses, list) or addresses:
                raise ValueError("deny_all must not contain network exceptions")
            return
        if intent["mode"] != "allow_exact" or not isinstance(addresses, list) or not addresses:
            raise ValueError("network intent requires deny_all or registered exact IPv4 addresses")
        if len(addresses) != len(set(addresses)) or not set(addresses) <= registered:
            raise ValueError("network intent contains an unregistered IPv4 destination")
        for address in addresses:
            if ipaddress.ip_address(address).version != 4:
                raise ValueError("network intent currently supports IPv4 only")
