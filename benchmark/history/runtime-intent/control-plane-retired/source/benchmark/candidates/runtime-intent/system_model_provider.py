"""DeepSeek transport for one live runtime-policy decision.

The credential is read only inside the calling process.  It is never included
in requests, receipts, logs, or raised errors.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any, Callable
import urllib.error
import urllib.request


class ModelTransportError(RuntimeError):
    """The one permitted retry did not produce a structured response."""


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def resolve_key(path: Path | None) -> str:
    key = os.getenv("DEEPSEEK_API_KEY", "").strip()
    if key:
        return key
    if path is None:
        raise ModelTransportError("DeepSeek credential reference is unavailable")
    text = path.read_text(encoding="utf-8-sig")
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError as error:
            raise ModelTransportError("credential document requires PyYAML") from error
        document = yaml.safe_load(text) or {}
    if not isinstance(document, dict):
        raise ModelTransportError("credential document must be an object")
    refs = document.get("refs") if isinstance(document.get("refs"), dict) else document
    key = str(refs.get("DEEPSEEK_API_KEY") or "").strip()
    if not key:
        raise ModelTransportError("DeepSeek credential reference is unavailable")
    return key


class DeepSeekProvider:
    """Policy-LLM Provider with temperature zero and one transport retry."""

    def __init__(
        self,
        credential: Path | None,
        model: str = "deepseek-flash",
        timeout: int = 120,
        record: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.api_key = resolve_key(credential)
        self.model = model
        self.timeout = timeout
        self.record = record
        self.last_metadata: dict[str, Any] | None = None

    def generate(
        self,
        instructions: str,
        payload: dict[str, Any],
        schema: dict[str, Any],
    ) -> dict[str, Any]:
        system = instructions + (
            "\n只返回满足以下 JSON Schema 的 JSON 对象，不输出解释、Markdown或私有推理：\n"
            + json.dumps(schema, ensure_ascii=False, sort_keys=True)
        )
        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
            ],
            "response_format": {"type": "json_object"},
            "max_tokens": 5000,
            "thinking": {"type": "disabled"},
            "temperature": 0,
        }
        encoded = json.dumps(
            body, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        failures = []
        for attempt in (1, 2):
            started = time.monotonic()
            try:
                request = urllib.request.Request(
                    "https://api.deepseek.com/chat/completions",
                    encoded,
                    {
                        "Authorization": "Bearer " + self.api_key,
                        "Content-Type": "application/json",
                    },
                )
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    result = json.load(response)
                content = result["choices"][0]["message"]["content"]
                parsed = json.loads(content)
                if not isinstance(parsed, dict):
                    raise ValueError("model output is not an object")
                metadata = {
                    "requested_model": self.model,
                    "response_model": result.get("model", self.model),
                    "attempts": attempt,
                    "duration_ms": round((time.monotonic() - started) * 1000),
                    "usage": result.get("usage", {}),
                    "input_hash": _digest(encoded),
                    "output_hash": _digest(content.encode("utf-8")),
                    "transport_status": "ok",
                    "reasoning_retained": False,
                }
                self.last_metadata = metadata
                if self.record:
                    self.record("model-invocation", metadata)
                    self.record("model-output", parsed)
                return parsed
            except urllib.error.HTTPError as error:
                failures.append(f"HTTP {error.code}")
            except (TimeoutError, OSError, KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError):
                failures.append("invalid or unavailable transport response")
        self.last_metadata = {
            "requested_model": self.model,
            "attempts": 2,
            "transport_status": "missing",
            "errors": failures,
            "input_hash": _digest(encoded),
            "reasoning_retained": False,
        }
        if self.record:
            self.record("model-invocation", self.last_metadata)
        raise ModelTransportError("DeepSeek transport failed after one retry")
