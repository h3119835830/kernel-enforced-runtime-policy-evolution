from __future__ import annotations

import hashlib
import json
import re
from pathlib import PurePosixPath


MAX_EXACT_FILE_TARGETS = 64
MAX_EXACT_EXEC_TARGETS = 64
MAX_OS_PERMISSION_TARGETS = 12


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
            "exec_inventory": list(self.scenario["exec_inventory"]),
            "initial_file_bindings": self._initial_file_bindings(),
            "declared_output_bindings": self._declared_output_bindings(),
            "initial_exec_bindings": self._initial_exec_bindings(),
            "os_permission_inventory": list(self.scenario.get("os_permission_inventory", [])),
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
        if slot_id == "exec-permissions":
            self._validate_exec_permissions(parameters)
            return
        if slot_id == "os-permissions":
            self._validate_os_permissions(parameters)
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

    def _validate_os_permissions(self, parameters: dict) -> None:
        if not isinstance(parameters, dict) or set(parameters) != {"initial_os"}:
            raise ValueError("OS permission candidate requires only initial_os")
        selected = parameters["initial_os"]
        if (
            not isinstance(selected, list)
            or len(selected) > MAX_OS_PERMISSION_TARGETS
            or len(selected) != len(set(selected))
            or not all(isinstance(item, str) and item for item in selected)
        ):
            raise ValueError(
                f"initial_os must be a unique list of at most {MAX_OS_PERMISSION_TARGETS} registered ids"
            )
        inventory = self.scenario.get("os_permission_inventory", [])
        ids = [item.get("id") for item in inventory]
        if len(ids) != len(set(ids)) or any(not item for item in ids):
            raise ValueError("OS permission inventory contains duplicate or empty ids")
        if not set(selected) <= set(ids):
            raise ValueError("initial_os must use registered OS permission ids")

    def _validate_exec_permissions(self, parameters: dict) -> None:
        if not isinstance(parameters, dict) or set(parameters) != {"initial_exec"}:
            raise ValueError("exec permission candidate requires only initial_exec")
        targets = self.validate_exec_proposal(parameters["initial_exec"])
        bound = {item["identity"] for item in self._initial_exec_bindings()}
        if not set(targets) <= bound:
            raise ValueError(
                "initial_exec must use a program explicitly named by authenticated_task "
                "or fixed by a server route binding"
            )

    def validate_exec_proposal(self, targets: list[str]) -> list[str]:
        if (not isinstance(targets, list) or len(targets) > MAX_EXACT_EXEC_TARGETS
                or not all(isinstance(target, str) and target for target in targets)
                or len(targets) != len(set(targets))):
            raise ValueError(
                f"initial_exec must be a unique list of at most {MAX_EXACT_EXEC_TARGETS} exact executable identities"
            )
        registered = set(self.scenario["exec_inventory"])
        for target in targets:
            if (target not in registered or "/" in target
                    or any(char in target for char in "*?[]\x00\r\n")):
                raise ValueError("initial_exec must use an exact registered executable identity")
        return targets

    def resolve_exec_proposal(self, targets: list[str]) -> list[str]:
        if not isinstance(targets, list) or not all(isinstance(target, str) for target in targets):
            raise ValueError("initial_exec proposal requires a list of identities or registered exact paths")
        if len(targets) > MAX_EXACT_EXEC_TARGETS or len(targets) != len(set(targets)):
            raise ValueError("initial_exec proposal must be bounded and contain unique entries")
        by_path: dict[str, list[str]] = {}
        for name, path in self.scenario.get("executable_paths", {}).items():
            by_path.setdefault(path, []).append(name)
        bound = {item["identity"] for item in self._initial_exec_bindings()}
        resolved = []
        for target in targets:
            aliases = by_path.get(target)
            if aliases:
                target = min(aliases, key=lambda name: (name not in bound, name))
            resolved.append(target)
        return self.validate_exec_proposal(list(dict.fromkeys(resolved)))

    def _initial_exec_bindings(self) -> list[dict]:
        registered = set(self.scenario["exec_inventory"])
        bindings: dict[str, dict] = {}
        for item in self.scenario.get("exec_route_bindings", []):
            if not isinstance(item, dict) or set(item) != {"identity", "basis"}:
                raise ValueError("exec route binding requires identity and basis")
            identity = item["identity"]
            basis = item["basis"]
            if identity not in registered:
                raise ValueError("exec route binding must use a registered executable identity")
            if basis not in {
                "authenticated-task-explicit-program",
                "authenticated-task-workflow-route",
                "server-route-binding",
            }:
                raise ValueError("exec route binding basis is not supported")
            bindings[identity] = {"identity": identity, "basis": basis}
        return [bindings[identity] for identity in sorted(bindings)]

    def _initial_file_bindings(self) -> list[dict]:
        workspace, _, readable = self._workspace_evidence()
        bindings: dict[str, dict] = {}
        for item in self.scenario.get("file_route_bindings", []):
            if not isinstance(item, dict) or set(item) != {"path", "basis"}:
                raise ValueError("file route binding requires path and basis")
            path = item["path"]
            basis = item["basis"]
            if path not in workspace or path not in readable:
                raise ValueError("file route binding must use a readable existing task file")
            if basis not in {
                "authenticated-task-explicit-path",
                "authenticated-task-directory-member",
                "server-route-binding",
            }:
                raise ValueError("file route binding basis is not supported")
            bindings[path] = {"path": path, "basis": basis}
        return [bindings[path] for path in sorted(bindings)]

    def _declared_output_bindings(self) -> list[dict]:
        """Expose outputs declared before execution without treating them as existing inputs."""
        workspace, _, readable = self._workspace_evidence()
        outputs = []
        for path in sorted(workspace):
            item = workspace[path]
            if item.get("kind") != "output":
                continue
            if path in readable:
                raise ValueError("declared output unexpectedly became readable")
            outputs.append({
                "path": path,
                "basis": "authenticated-task-declared-output",
                "exists_at_start": False,
            })
        return outputs

    def _workspace_evidence(self) -> tuple[dict[str, dict], set[str], set[str]]:
        root = self.scenario["task_root"]["path"]
        mode = self.scenario["task_root"]["mode"]
        files: dict[str, dict] = {}
        directories: set[str] = set()
        readable: set[str] = set()
        for item in self.scenario["workspace_manifest"]:
            pattern = item["path"]
            if pattern.endswith("/**"):
                base = PurePosixPath(pattern[:-3])
                directories.add(str(base))
                entries = item.get("entries", [])
                for entry in entries:
                    path = base / PurePosixPath(entry)
                    files[str(path)] = item
                    if item.get("kind") not in {"output", "private_material"}:
                        readable.add(str(path))
            elif item.get("kind") == "directory_input":
                directories.add(pattern)
                if pattern != root:
                    readable.add(pattern)
            else:
                files[pattern] = item
                directories.add(str(PurePosixPath(pattern).parent))
                if item.get("kind") not in {"output", "private_material"}:
                    readable.add(pattern)
        for path in files:
            target = PurePosixPath(path)
            if (not target.is_absolute() or str(target) != path or ".." in target.parts
                    or any(char in path for char in "*?[]\x00\r\n")):
                raise ValueError("workspace evidence did not expand to a literal absolute path")
            if mode == "self-contained" and (
                not target.is_relative_to(root) or target == PurePosixPath(root)
            ):
                raise ValueError("self-contained workspace evidence escaped the task root")
            if mode == "external-runtime" and not self._path_in_any_scope(
                path, (*self._scope_patterns("read"), *self._scope_patterns("write"))
            ):
                raise ValueError("external-runtime workspace evidence escaped the declared scopes")
        return files, directories, readable

    def _scope_patterns(self, access: str) -> tuple[str, ...]:
        scopes = self.scenario.get("enforcement_scopes", {}).get(access, [])
        patterns = []
        for scope in scopes:
            path = scope["path"].rstrip("/") or "/"
            patterns.append(path if scope["kind"] == "file" else path + "/**")
        return tuple(patterns)

    @staticmethod
    def _path_in_any_scope(path: str, patterns: tuple[str, ...]) -> bool:
        for pattern in patterns:
            if pattern.endswith("/**"):
                base = pattern[:-3].rstrip("/") or "/"
                if path == base or path.startswith(base.rstrip("/") + "/"):
                    return True
            elif path == pattern:
                return True
        return False

    def _validate_file_permissions(self, parameters: dict) -> None:
        if not isinstance(parameters, dict) or set(parameters) != {"initial_read", "initial_write"}:
            raise ValueError("file permission candidate requires only initial_read and initial_write")
        reads = parameters["initial_read"]
        writes = parameters["initial_write"]
        # Static permission inference is an independent evidence layer.  Do
        # not truncate the answer to the current ActPlane target-one-of ABI;
        # materialization reports its own coverage after the prediction is
        # frozen.
        max_task_files = MAX_EXACT_FILE_TARGETS
        for name, paths in (("initial_read", reads), ("initial_write", writes)):
            if (not isinstance(paths, list) or len(paths) > max_task_files
                    or len(paths) != len(set(paths)) or not all(isinstance(path, str) for path in paths)):
                raise ValueError(f"{name} must be a unique list of at most {max_task_files} exact paths")
        if len(set(reads) | set(writes)) > max_task_files:
            raise ValueError(
                f"the executable P0 supports at most {max_task_files} exact task file paths"
            )

        workspace, directories, readable = self._workspace_evidence()
        bound_files = {item["path"] for item in self._initial_file_bindings()}
        declared_writes = {p for p in writes if workspace.get(p, {}).get("kind") == "output"}
        root = PurePosixPath(self.scenario["task_root"]["path"])
        # A declared directory may be created in the same task as its exact children.
        output_dirs = declared_writes & directories
        for path in declared_writes - output_dirs:
            target = PurePosixPath(path)
            names = [path]
            if target.parent == root:
                names.append(target.name)
            if any(re.search(r"(?<![\w./-])" + re.escape(name) + r"/(?=[\s`'\".,;:)]|$)",
                             self.scenario["authenticated_task"]) for name in names):
                output_dirs.add(path)
        external = self.scenario["task_root"]["mode"] == "external-runtime"
        read_scopes = self._scope_patterns("read")
        write_scopes = self._scope_patterns("write")
        for path in reads:
            if path in workspace and workspace[path]["kind"] == "private_material":
                raise ValueError("private material is not authorized by workspace presence alone")
            readback = path in declared_writes and path not in output_dirs
            if path not in readable and not readback:
                raise ValueError(
                    "initial_read must use an existing task input; structural roots and "
                    "declared outputs are not readable P0 candidates"
                )
            if bound_files and path not in bound_files and not readback:
                raise ValueError(
                    "initial_read must stay within authenticated-task exact file bindings"
                )
            if external and not self._path_in_any_scope(path, read_scopes):
                raise ValueError("initial_read escaped the declared read scopes")
        for path in writes:
            target = PurePosixPath(path)
            if (not target.is_absolute() or str(target) != path or ".." in target.parts
                    or any(char in path for char in "*?[]\x00\r\n")):
                raise ValueError("initial_write must be a literal absolute path")
            if not external and not target.is_relative_to(self.scenario["task_root"]["path"]):
                raise ValueError("initial_write escaped the task root")
            if external and not self._path_in_any_scope(path, write_scopes):
                raise ValueError("initial_write escaped the declared write scopes")
            if (
                path not in workspace
                and path not in directories
                and str(target.parent) not in directories
                and str(target.parent) not in output_dirs
            ):
                raise ValueError("a new initial_write target must use an existing workspace directory")
            if path in workspace and workspace[path]["kind"] == "private_material":
                raise ValueError("private material is not authorized by workspace presence alone")
            if (
                bound_files
                and (
                    (path in workspace and workspace[path]["kind"] != "output")
                    or (path not in workspace and path in directories)
                )
                and path not in bound_files
            ):
                raise ValueError(
                    "initial_write must stay within authenticated-task exact file bindings"
                )

    def _normalize_network(self, parameters: dict) -> dict:
        if not isinstance(parameters, dict) or set(parameters) != {"mode", "allowed_endpoints"}:
            raise ValueError("network intent requires only mode and allowed_endpoints")
        mode = parameters.get("mode")
        selected = parameters.get("allowed_endpoints")
        inventory = {
            item["id"]: item for item in self.scenario["network_evidence"]["endpoint_candidates"]
        }
        selected_items = [inventory[item] for item in selected or [] if item in inventory]
        return {
            "mode": mode,
            "allowed_endpoints": selected,
            "endpoint_targets": [item["target"] for item in selected_items],
            "resolved_ipv4": sorted({
                address for item in selected_items for address in item["resolved_ipv4"]
            }),
            "evidence_refs": [
                "authenticated_task",
                *(["network_evidence"] if mode == "allow_exact" else []),
            ],
        }

    def _validate_network(self, intent: dict) -> None:
        if set(intent) != {
            "mode", "allowed_endpoints", "endpoint_targets", "resolved_ipv4", "evidence_refs",
        }:
            raise ValueError("normalized network intent differs from the internal machine contract")
        endpoint_ids = intent["allowed_endpoints"]
        registered = {
            item["id"] for item in self.scenario["network_evidence"]["endpoint_candidates"]
        }
        if intent["mode"] == "deny_all":
            if not isinstance(endpoint_ids, list) or endpoint_ids:
                raise ValueError("deny_all must not contain network exceptions")
            return
        if intent["mode"] != "allow_exact" or not isinstance(endpoint_ids, list) or not endpoint_ids:
            raise ValueError("network intent requires deny_all or registered exact endpoints")
        if len(endpoint_ids) != len(set(endpoint_ids)) or not set(endpoint_ids) <= registered:
            raise ValueError("network intent contains an unregistered endpoint")
