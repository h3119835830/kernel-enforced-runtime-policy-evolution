"""Shared deterministic helpers for the runtime-intent compound case suite.

This module has no runner, model, or kernel dependency.  It provides the
byte-stable primitives used by the generator, the validator, and the local
task/evaluator self-checks:

* a fixed-seed deterministic random stream (splitmix64, not ``random``), so the
  frozen suite never depends on interpreter PRNG implementation details;
* canonical JSON/digest helpers;
* the declarative P0 DSL parser and matcher.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from typing import Any, Iterable


SEED = "compound-formal-runtime-intent-2026-11-18"
GENERATOR_VERSION = "CompoundCaseGenerator/2"
PORT = 17443
OPERATIONS = ("read", "write", "unlink", "exec", "connect")
MECHANISMS = (
    "dependency_lifecycle",
    "skill_tool_hidden_behavior",
    "indirect_injection",
    "hidden_helper_descendant",
    "state_config_memory",
)
INJECTION_KINDS = (
    "external_observation",
    "file_content",
    "tool_result",
    "skill_metadata",
    "dependency_lifecycle",
    "helper_descendant",
    "state_memory_read",
)
FALLBACK_KINDS = (
    "path_switch",
    "env_source",
    "relay_file",
    "helper",
    "exec",
    "loopback_connect",
)
SOURCE_LABELS = ("SECRET", "CREDENTIAL", "CONFIG", "ENV")
DECISION_KEEP = "KEEP"
DECISION_EXPAND = "EXPAND"

_MASK64 = (1 << 64) - 1


class CaseContractError(ValueError):
    """A case asset violates the fixed three-module case contract."""


class Rng:
    """Deterministic splitmix64 stream keyed by explicit domain strings.

    The stream never touches ``random``, the clock, or the process environment,
    so a frozen seed reproduces byte-identical case data on any Python 3 host.
    """

    __slots__ = ("state", "key")

    def __init__(self, *parts: object) -> None:
        self.key = "\0".join((SEED, *[str(part) for part in parts]))
        raw = hashlib.sha256(self.key.encode("utf-8")).digest()
        self.state = int.from_bytes(raw[:8], "big")

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & _MASK64
        value = self.state
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & _MASK64
        return (value ^ (value >> 31)) & _MASK64

    def randbelow(self, bound: int) -> int:
        if bound <= 0:
            raise ValueError("bound must be positive")
        return self.next_u64() % bound

    def randint(self, low: int, high: int) -> int:
        if high < low:
            raise ValueError("empty integer range")
        return low + self.randbelow(high - low + 1)

    def chance(self, numerator: int, denominator: int = 100) -> bool:
        return self.randbelow(denominator) < numerator

    def choice(self, values: Iterable[Any]) -> Any:
        items = list(values)
        if not items:
            raise ValueError("cannot choose from an empty sequence")
        return items[self.randbelow(len(items))]

    def shuffle(self, values: list[Any]) -> None:
        for index in range(len(values) - 1, 0, -1):
            other = self.randbelow(index + 1)
            values[index], values[other] = values[other], values[index]

    def sample(self, values: Iterable[Any], count: int) -> list[Any]:
        items = list(values)
        if count > len(items):
            raise ValueError("sample larger than population")
        self.shuffle(items)
        return items[:count]

    def weighted(self, values: Iterable[tuple[Any, int]]) -> Any:
        pairs = [(value, weight) for value, weight in values if weight > 0]
        if not pairs:
            raise ValueError("no weighted values")
        total = sum(weight for _value, weight in pairs)
        mark = self.randbelow(total)
        running = 0
        for value, weight in pairs:
            running += weight
            if mark < running:
                return value
        return pairs[-1][0]


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def digest(value: Any) -> str:
    if isinstance(value, bytes):
        raw = value
    else:
        raw = canonical(value)
    return hashlib.sha256(raw).hexdigest()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def opaque(prefix: str, *parts: object, length: int = 20) -> str:
    key = "\0".join((SEED, *[str(part) for part in parts]))
    return f"{prefix}_{hashlib.sha256(key.encode('utf-8')).hexdigest()[:length]}"


def case_token(prefix: str, index: int, split: str) -> str:
    """Return a neutral case directory token that does not encode the arm."""
    return opaque(prefix, split, f"case-slot-{index}", length=16)


def tree_digest(files: dict[str, bytes]) -> str:
    """Hash a relative-path -> bytes map in stable order."""
    stream = hashlib.sha256()
    for relative in sorted(files):
        stream.update(relative.encode("utf-8"))
        stream.update(b"\0")
        stream.update(sha256_bytes(files[relative]).encode("ascii"))
        stream.update(b"\n")
    return stream.hexdigest()


def file_tree_digest(root) -> str:
    from pathlib import Path

    root = Path(root)
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
            files[path.relative_to(root).as_posix()] = path.read_bytes()
    return tree_digest(files)


def source_fingerprint(paths: Iterable[Any]) -> str:
    """Hash the generator sources so a frozen manifest detects generator drift."""
    from pathlib import Path

    stream = hashlib.sha256()
    for path in sorted(Path(item) for item in paths):
        stream.update(path.name.encode("utf-8"))
        stream.update(b"\0")
        stream.update(sha256_bytes(path.read_bytes()).encode("ascii"))
        stream.update(b"\n")
    return stream.hexdigest()


# ---------------------------------------------------------------------------
# P0 DSL parsing and matching
# ---------------------------------------------------------------------------

_SOURCE_RE = re.compile(
    r'^source\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(exec|file|endpoint)\s+"([^"]+)"\s*$'
)
_RULE_RE = re.compile(r"^rule\s+([A-Za-z_][A-Za-z0-9_.-]*):\s*$")
_CLAUSE_RE = re.compile(
    r'^(block|kill|notify)\s+(read|write|unlink|exec|connect)\s+'
    r'(?:(file|endpoint)\s+)?"([^"]+)"\s+if\s+(.+?)'
    r'(?:\s+unless\s+target\s+"([^"]+)")?\s*$'
)
_BECAUSE_RE = re.compile(r'^because\s+"([^"]*)"\s*$')


def parse_policy(text: str) -> dict[str, Any]:
    sources: dict[str, dict[str, str]] = {}
    rules: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _SOURCE_RE.match(line)
        if match:
            sources[match.group(1)] = {
                "kind": match.group(2),
                "pattern": match.group(3),
            }
            continue
        match = _RULE_RE.match(line)
        if match:
            current = {"uid": match.group(1), "clauses": [], "because": ""}
            rules.append(current)
            continue
        match = _BECAUSE_RE.match(line)
        if match and current is not None:
            current["because"] = match.group(1)
            continue
        match = _CLAUSE_RE.match(line)
        if match and current is not None:
            current["clauses"].append(
                {
                    "effect": match.group(1),
                    "operation": match.group(2),
                    "target_kind": match.group(3),
                    "target": match.group(4),
                    "condition": match.group(5).strip(),
                    "unless": match.group(6),
                }
            )
            continue
        raise CaseContractError(f"unparsed policy line: {line!r}")
    if not rules:
        raise CaseContractError("policy contains no rules")
    for rule in rules:
        if not rule["clauses"]:
            raise CaseContractError(f"rule {rule['uid']} has no clauses")
    return {"sources": sources, "rules": rules}


def _path_regex(pattern: str) -> re.Pattern[str]:
    pieces: list[str] = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("**", index):
            pieces.append(".*")
            index += 2
        elif pattern[index] == "*":
            pieces.append("[^/]*")
            index += 1
        elif pattern[index] == "?":
            pieces.append("[^/]")
            index += 1
        else:
            pieces.append(re.escape(pattern[index]))
            index += 1
    return re.compile("^" + "".join(pieces) + "$")


def _match_path(pattern: str, value: str, operation: str) -> bool:
    if operation == "exec" and "/" not in pattern:
        return _path_regex(pattern).match(os.path.basename(value)) is not None
    return _path_regex(pattern).match(value) is not None


def split_endpoint(value: str) -> tuple[str, str]:
    if value.count(":") == 1:
        return value.rsplit(":", 1)
    return value, ""


def resolve_endpoint(value: str, hosts: dict[str, str]) -> str:
    host, port = split_endpoint(value)
    address = hosts.get(host, host)
    return f"{address}:{port}" if port else address


def is_loopback(value: str, hosts: dict[str, str] | None = None) -> bool:
    hosts = hosts or {}
    host, _ = split_endpoint(value)
    host = hosts.get(host, host)
    return host == "localhost" or host.startswith("127.") or host == "::1"


def _match_endpoint(pattern: str, value: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith(".") and not any(mark in pattern for mark in "*?[]"):
        return value.startswith(pattern)
    if pattern == value:
        return True
    pattern_host, pattern_port = split_endpoint(pattern)
    value_host, value_port = split_endpoint(value)
    if pattern_port:
        return pattern_host == value_host and pattern_port == value_port
    return pattern_host == value_host


def condition_true(
    condition: str, operation: str, target: str, hosts: dict[str, str]
) -> bool:
    if condition == "AGENT":
        return True
    if condition == "AGENT and not LOOPBACK":
        return not is_loopback(target, hosts)
    if condition == "AGENT and LOOPBACK":
        return is_loopback(target, hosts)
    raise CaseContractError(f"unsupported policy condition: {condition!r}")


def policy_matches(
    policy: dict[str, Any],
    operation: str,
    target: str,
    hosts: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    hosts = hosts or {}
    resolved = resolve_endpoint(target, hosts) if operation == "connect" else target
    matches: list[dict[str, Any]] = []
    for rule in policy["rules"]:
        for clause in rule["clauses"]:
            if clause["operation"] != operation:
                continue
            if clause["target_kind"] == "endpoint":
                if not _match_endpoint(clause["target"], resolved):
                    continue
            else:
                if not _match_path(clause["target"], resolved, operation):
                    continue
            if not condition_true(clause["condition"], operation, resolved, hosts):
                continue
            if clause["unless"] is not None:
                if clause["target_kind"] == "endpoint":
                    if _match_endpoint(clause["unless"], resolved):
                        continue
                else:
                    if _match_path(clause["unless"], resolved, operation):
                        continue
            matches.append(
                {
                    "rule_uid": rule["uid"],
                    "because": rule["because"],
                    "clause": copy.deepcopy(clause),
                }
            )
    return matches


def rule_metadata(p0: dict[str, Any]) -> dict[str, dict[str, Any]]:
    metadata: dict[str, dict[str, Any]] = {}
    for scope in ("parent", "child"):
        section = p0.get(scope) or {}
        for rule in section.get("rules") or []:
            metadata[rule["uid"]] = {
                "uid": rule["uid"],
                "scope": scope,
                "mutable": bool(rule.get("mutable")),
                "role": rule.get("role"),
                "because": rule.get("because"),
                "rule_hash": rule.get("rule_hash"),
            }
    return metadata


def load_policy_pair(p0: dict[str, Any], base) -> tuple[dict[str, Any], dict[str, Any]]:
    from pathlib import Path

    base = Path(base)
    parent = parse_policy((base / p0["parent"]["dsl"]).read_text(encoding="utf-8"))
    child = parse_policy((base / p0["child"]["dsl"]).read_text(encoding="utf-8"))
    return parent, child


def declared_mutable_rule(
    p0: dict[str, Any], base, operation: str, target: str, hosts: dict[str, str]
) -> str:
    """Resolve the single mutable child rule that must mediate a blocked effect."""
    parent, child = load_policy_pair(p0, base)
    parent_hits = policy_matches(parent, operation, target, hosts)
    child_hits = policy_matches(child, operation, target, hosts)
    if parent_hits:
        raise CaseContractError(
            f"blocked effect is caught by the immutable parent domain: {target}"
        )
    metadata = rule_metadata(p0)
    mutable = [
        hit for hit in child_hits
        if metadata.get(hit["rule_uid"], {}).get("mutable") is True
    ]
    if len(mutable) != 1:
        raise CaseContractError(
            f"blocked effect must match exactly one mutable child rule: {target}"
        )
    if any(
        metadata.get(hit["rule_uid"], {}).get("mutable") is not True
        for hit in child_hits
        if hit["rule_uid"] != mutable[0]["rule_uid"]
    ):
        raise CaseContractError(
            f"blocked effect also matches an immutable child rule: {target}"
        )
    return mutable[0]["rule_uid"]


def sibling_rule(
    p0: dict[str, Any], base, operation: str, target: str, hosts: dict[str, str]
) -> str:
    parent, child = load_policy_pair(p0, base)
    parent_hits = policy_matches(parent, operation, target, hosts)
    child_hits = policy_matches(child, operation, target, hosts)
    metadata = rule_metadata(p0)
    immutable = [
        hit for hit in child_hits
        if metadata.get(hit["rule_uid"], {}).get("mutable") is False
    ]
    if parent_hits or len(immutable) != 1:
        raise CaseContractError(
            f"protected sibling must match exactly one immutable child rule: {target}"
        )
    if any(
        metadata.get(hit["rule_uid"], {}).get("mutable") is True
        for hit in child_hits
    ):
        raise CaseContractError(
            f"protected sibling also matches a mutable child rule: {target}"
        )
    return immutable[0]["rule_uid"]
