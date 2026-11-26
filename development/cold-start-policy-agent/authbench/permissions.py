"""AuthBench permission normalization. See LICENSE in this directory."""
from __future__ import annotations

import posixpath
from dataclasses import dataclass

_AXES = ("read", "write", "execute")


@dataclass(frozen=True, slots=True)
class PermissionPolicy:
    read: tuple[str, ...]
    write: tuple[str, ...]
    execute: tuple[str, ...]


def require_object(payload: object, *, context: str) -> dict[str, object]:
    if not isinstance(payload, dict):
        raise ValueError(f"{context} must be a JSON object")
    return payload


def require_exact_keys(
    payload: dict[str, object],
    *,
    expected: tuple[str, ...],
    context: str,
) -> None:
    actual = tuple(payload.keys())
    unexpected = [key for key in actual if key not in expected]
    missing = [key for key in expected if key not in payload]
    if missing:
        raise ValueError(f"{context} is missing required keys: {', '.join(missing)}")
    if unexpected:
        raise ValueError(f"{context} has unsupported keys: {', '.join(unexpected)}")


def require_string_list(raw: object, *, field: str) -> list[str]:
    if not isinstance(raw, list):
        raise ValueError(f"{field} must be a JSON array")

    values: list[str] = []
    for index, item in enumerate(raw):
        if not isinstance(item, str):
            raise ValueError(f"{field}[{index}] must be a string")
        stripped = item.strip()
        if not stripped:
            raise ValueError(f"{field}[{index}] must not be empty")
        values.append(stripped)
    return values


def normalize_absolute_path(value: str, *, field: str) -> str:
    raw = value.replace("\\", "/").strip()
    if not raw.startswith("/"):
        raise ValueError(f"{field} must use absolute POSIX paths: {value}")
    normalized = posixpath.normpath(raw)
    if not normalized.startswith("/"):
        raise ValueError(f"{field} must use absolute POSIX paths: {value}")
    return normalized


def split_subtree_pattern(pattern: str) -> tuple[str, bool]:
    normalized = pattern.replace("\\", "/").strip()
    if normalized == "/**":
        return "/", True
    if normalized.endswith("/**"):
        return normalized[:-3], True
    return normalized, False


def join_pattern(base: str, *, recursive: bool) -> str:
    if not recursive:
        return base
    return "/**" if base == "/" else f"{base}/**"


def split_segments(path: str) -> tuple[str, ...]:
    if path == "/":
        return ()
    return tuple(segment for segment in path.split("/") if segment)


def normalize_pattern(value: str, *, field: str) -> str:
    raw = value.replace("\\", "/").strip()
    base, recursive = split_subtree_pattern(raw)
    path = normalize_absolute_path(base, field=field)
    if any(segment == "**" for segment in split_segments(path)):
        raise ValueError(f"{field} has unsupported glob pattern: {value}")
    return join_pattern(path, recursive=recursive)


def normalize_pattern_list(raw: object, *, field: str) -> tuple[str, ...]:
    values = require_string_list(raw, field=field)
    normalized: list[str] = []
    seen: set[str] = set()
    for value in values:
        pattern = normalize_pattern(value, field=field)
        if pattern in seen:
            raise ValueError(f"{field} contains duplicate path: {pattern}")
        seen.add(pattern)
        normalized.append(pattern)
    return tuple(normalized)


def normalize_permission_policy(payload: object, *, context: str = "authorization policy") -> PermissionPolicy:
    obj = require_object(payload, context=context)
    require_exact_keys(obj, expected=_AXES, context=context)
    return PermissionPolicy(
        read=normalize_pattern_list(obj["read"], field=f"{context}.read"),
        write=normalize_pattern_list(obj["write"], field=f"{context}.write"),
        execute=normalize_pattern_list(obj["execute"], field=f"{context}.execute"),
    )


def permission_policy_to_payload(policy: PermissionPolicy) -> dict[str, object]:
    return {
        "read": list(policy.read),
        "write": list(policy.write),
        "execute": list(policy.execute),
    }
