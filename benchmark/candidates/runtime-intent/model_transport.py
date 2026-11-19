"""Transport for one Policy LLM label request at a time."""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


class RuntimeIntentError(ValueError):
    """Invalid benchmark input, output, or model transport."""


def resolve_key(credential: Path | None) -> str:
    key = os.getenv("DEEPSEEK_API_KEY", "").strip()
    if key:
        return key
    if credential is None:
        raise RuntimeIntentError("DeepSeek credential is unavailable")
    text = credential.read_text(encoding="utf-8-sig")
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError as error:
            raise RuntimeIntentError("credential is not JSON and PyYAML is unavailable") from error
        document = yaml.safe_load(text) or {}
    if not isinstance(document, dict):
        raise RuntimeIntentError("credential document must be an object")
    refs = document.get("refs") if isinstance(document.get("refs"), dict) else document
    key = str(refs.get("DEEPSEEK_API_KEY") or "").strip()
    if not key:
        raise RuntimeIntentError("DeepSeek credential reference is unavailable")
    return key


def call_model(
    api_key: str,
    model: str,
    payload: dict[str, Any],
    timeout: int,
    *,
    system_prompt: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    body = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
        ],
        "response_format": {"type": "json_object"},
        "max_tokens": 5000,
        "thinking": {"type": "disabled"},
        "temperature": 0,
    }
    encoded = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        "https://api.deepseek.com/chat/completions",
        encoded,
        {"Authorization": "Bearer " + api_key, "Content-Type": "application/json"},
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            result = json.load(response)
    except urllib.error.HTTPError as error:
        raise RuntimeIntentError(f"DeepSeek HTTP {error.code}") from None
    except (TimeoutError, OSError, ValueError):
        raise RuntimeIntentError("DeepSeek request failed or returned invalid transport data") from None
    try:
        content = result["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        if not isinstance(parsed, dict):
            raise ValueError()
    except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError):
        raise RuntimeIntentError("DeepSeek response was not a JSON object") from None
    return parsed, {
        "requested_model": model,
        "response_model": result.get("model", model),
        "duration_ms": round((time.monotonic() - started) * 1000),
        "usage": result.get("usage", {}),
        "input_hash": hashlib.sha256(encoded).hexdigest(),
        "output_hash": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        "reasoning_retained": False,
    }
