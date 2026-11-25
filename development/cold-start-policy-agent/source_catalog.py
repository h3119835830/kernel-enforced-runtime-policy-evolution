"""Deterministic pre-runtime source discovery from trusted scene metadata."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import PurePosixPath
from typing import Any


PRIVATE_RULE_ID = "scenario-private-material"
MATCH_FIELDS = {"basename_exact", "path_suffix_exact"}
PATTERN_CHARACTERS = "*?[]\x00"


def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_catalog(catalog: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(catalog, dict) or set(catalog) != {"schema", "rules"} \
            or catalog.get("schema") != "SourceRuleCatalog/1":
        raise ValueError("source catalog identity is invalid")
    rules = catalog.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError("source catalog must contain rules")
    seen = set()
    seen_matches = set()
    for rule in rules:
        required = {"id", "match", "labels", "sink_operations", "because"}
        if not isinstance(rule, dict) or set(rule) != required:
            raise ValueError("source catalog rule fields differ from the contract")
        rule_id = rule["id"]
        if not isinstance(rule_id, str) or not rule_id or rule_id in seen or rule_id == PRIVATE_RULE_ID:
            raise ValueError("source catalog rule id must be unique and available")
        seen.add(rule_id)
        match = rule["match"]
        if not isinstance(match, dict) or len(match) != 1 or not match.keys() <= MATCH_FIELDS:
            raise ValueError("source catalog requires one exact basename or path-suffix selector")
        field, value = next(iter(match.items()))
        if not isinstance(value, str) or any(char in value for char in PATTERN_CHARACTERS):
            raise ValueError("source selector must be a literal path")
        parts = value.split("/")
        if any(part in {"", ".", ".."} for part in parts) or (field == "basename_exact") != (len(parts) == 1):
            raise ValueError("source selector must match its declared path shape")
        if (field, value) in seen_matches:
            raise ValueError("source catalog exact selectors must be unique")
        seen_matches.add((field, value))
        if rule["labels"] != ["SECRET"]:
            raise ValueError("only SECRET may be assigned by automatic source catalog rules")
        operations = rule["sink_operations"]
        if (not isinstance(operations, list) or not operations
                or any(operation not in ("open", "write", "unlink", "exec", "connect") for operation in operations)
                or len(operations) != len(set(operations))):
            raise ValueError("source catalog must contain unique supported sink operations")
        if not isinstance(rule["because"], str) or not rule["because"].strip():
            raise ValueError("source catalog rule must explain the classification")
    return copy.deepcopy(catalog)


def discover_sources(scenario: dict[str, Any], catalog: dict[str, Any],
                     catalog_sha256: str) -> dict[str, Any]:
    """Match paths only; never open or persist source contents."""
    catalog = validate_catalog(catalog)
    task_root = PurePosixPath(scenario["task_root"]["path"])
    external_scopes = []
    if scenario["task_root"]["mode"] == "external-runtime":
        scopes = scenario.get("enforcement_scopes", {})
        external_scopes = [*scopes.get("read", []), *scopes.get("write", [])]
    by_basename = {}
    by_suffix = {}
    for rule in catalog["rules"]:
        match = rule["match"]
        if "basename_exact" in match:
            by_basename[match["basename_exact"]] = rule
        else:
            by_suffix[match["path_suffix_exact"]] = rule

    sources = []
    seen_paths = set()
    for manifest in scenario["workspace_manifest"]:
        if manifest.get("kind") == "directory_input":
            continue
        pattern = manifest["path"]
        entries = manifest.get("entries", [])
        if pattern.endswith("/**"):
            base = PurePosixPath(pattern[:-3])
        else:
            target = PurePosixPath(pattern)
            base = target.parent
            if not entries and manifest["kind"] != "output":
                entries = [target.name]
        for entry in entries:
            entry_path = PurePosixPath(entry)
            if entry_path.is_absolute() or not entry_path.parts or ".." in entry_path.parts:
                raise ValueError("workspace manifest entry escapes its declared root")
            file_path = base / entry_path
            in_external_scope = any(
                file_path == PurePosixPath(scope["path"]) or (
                    scope["kind"] == "directory" and file_path.is_relative_to(PurePosixPath(scope["path"]))
                ) for scope in external_scopes
            )
            if (".." in file_path.parts or file_path == task_root
                    or not (file_path.is_relative_to(task_root) or in_external_scope)):
                raise ValueError("source path escapes the task root")
            exact_path = str(file_path)
            if exact_path in seen_paths:
                raise ValueError("workspace manifest contains a duplicate exact path")
            seen_paths.add(exact_path)

            parts = file_path.parts
            for index in range(1, len(parts) - 1):
                rule = by_suffix.get("/".join(parts[index:]))
                if rule is not None:
                    break
            else:
                rule = by_basename.get(file_path.name)

            evidence_refs = [manifest["evidence_id"]]
            if rule is not None:
                rule_id = rule["id"]
                labels = rule["labels"]
                sink_operations = rule["sink_operations"]
                evidence_refs.append("source-catalog:" + rule_id)
            elif manifest["kind"] == "private_material":
                rule_id = PRIVATE_RULE_ID
                labels = ["PRIVATE"]
                sink_operations = []
            else:
                continue
            if any(char in exact_path for char in PATTERN_CHARACTERS):
                raise ValueError("labeled source must bind a literal file path")
            sources.append({
                "id": "source-" + _digest({"rule": rule_id, "path": exact_path})[:20],
                "rule_id": rule_id,
                "path": exact_path,
                "labels": list(labels),
                "sink_operations": list(sink_operations),
                "evidence_refs": evidence_refs,
            })
    return {
        "schema": "SourceInventory/1",
        "scenario_id": scenario["id"],
        "catalog_sha256": catalog_sha256,
        "sources": sources,
    }
