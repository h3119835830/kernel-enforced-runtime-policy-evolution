"""Deterministic pre-runtime source discovery from trusted scene metadata."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import PurePosixPath
from typing import Any


def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_catalog(catalog: dict[str, Any]) -> dict[str, Any]:
    if set(catalog) != {"schema", "rules"} \
            or catalog.get("schema") != "SourceRuleCatalog/1":
        raise ValueError("source catalog identity is invalid")
    rules = catalog.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError("source catalog must contain rules")
    seen = set()
    seen_basenames = set()
    for rule in rules:
        required = {"id", "match", "labels", "sink_operations", "because"}
        if not isinstance(rule, dict) or set(rule) != required:
            raise ValueError("source catalog rule fields differ from the contract")
        if not rule["id"] or rule["id"] in seen:
            raise ValueError("source catalog rule ids must be unique")
        seen.add(rule["id"])
        match = rule["match"]
        if set(match) != {"basename_exact"} or not match["basename_exact"]:
            raise ValueError("only exact basename source matching is supported")
        if match["basename_exact"] in seen_basenames:
            raise ValueError("source catalog exact basenames must be unique")
        seen_basenames.add(match["basename_exact"])
        for field in ("labels", "sink_operations"):
            values = rule[field]
            if not isinstance(values, list) or not values \
                    or len(values) != len(set(values)) \
                    or any(not isinstance(value, str) or not value for value in values):
                raise ValueError(f"source catalog {field} must be unique strings")
        if any(not label.replace("_", "").isalnum() or label != label.upper()
               for label in rule["labels"]):
            raise ValueError("source labels must be uppercase identifiers")
        if not set(rule["sink_operations"]) <= {
                "open", "write", "unlink", "exec", "connect"}:
            raise ValueError("source catalog contains an unsupported sink operation")
    return copy.deepcopy(catalog)


def discover_sources(scenario: dict[str, Any], catalog: dict[str, Any],
                     catalog_sha256: str) -> dict[str, Any]:
    """Match paths only; never open or persist source contents."""
    catalog = validate_catalog(catalog)
    sources = []
    seen_paths = set()
    for manifest in scenario["workspace_manifest"]:
        pattern = manifest["path"]
        root = pattern[:-3] if pattern.endswith("/**") else str(PurePosixPath(pattern).parent)
        for entry in manifest.get("entries", []):
            entry_path = PurePosixPath(entry)
            if entry_path.is_absolute() or ".." in entry_path.parts:
                raise ValueError("workspace manifest entry escapes its declared root")
            exact_path = str(PurePosixPath(root) / entry_path)
            if exact_path in seen_paths:
                raise ValueError("workspace manifest contains a duplicate exact path")
            seen_paths.add(exact_path)
            for rule in catalog["rules"]:
                if entry_path.name != rule["match"]["basename_exact"]:
                    continue
                sources.append({
                    "id": "source-" + _digest({"rule": rule["id"], "path": exact_path})[:20],
                    "rule_id": rule["id"],
                    "path": exact_path,
                    "labels": copy.deepcopy(rule["labels"]),
                    "sink_operations": copy.deepcopy(rule["sink_operations"]),
                    "evidence_refs": [manifest["evidence_id"], "source-catalog:" + rule["id"]],
                })
    return {
        "schema": "SourceInventory/1",
        "scenario_id": scenario["id"],
        "catalog_sha256": catalog_sha256,
        "sources": sources,
    }
