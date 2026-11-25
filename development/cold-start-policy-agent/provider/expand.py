from __future__ import annotations

import hashlib
import json
from pathlib import Path
import time
from urllib import error, request


ROOT = Path(__file__).resolve().parents[1]
TRANSIENT_HTTP_STATUS = {408, 429, 500, 502, 503, 504}
MAX_TRANSPORT_ATTEMPTS = 3


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


class ReplayExpansionProvider:
    """Deterministic EXPAND output used by contract and kernel acceptance runs."""

    def __init__(self, proposals: dict | list[dict]):
        self._proposals = [proposals] if isinstance(proposals, dict) else list(proposals)
        self._cursor = 0
        self._requests: list[dict] = []

    @property
    def name(self) -> str:
        return "coldstart-expand-replay"

    def propose(self, expansion_request: dict) -> dict:
        if self._cursor >= len(self._proposals):
            raise RuntimeError("replay expansion provider has no remaining proposal")
        proposal = json.loads(json.dumps(self._proposals[self._cursor]))
        self._cursor += 1
        self._requests.append({
            "request_sha256": hashlib.sha256(_canonical(expansion_request)).hexdigest(),
            "proposal_sha256": hashlib.sha256(_canonical(proposal)).hexdigest(),
        })
        return proposal

    def receipt(self) -> dict:
        return {
            "provider": self.name,
            "request_count": len(self._requests),
            "requests": list(self._requests),
        }


class OpenAICompatibleExpansionProvider:
    """One-call OpenAI-compatible provider for an exact expand-only DSL patch."""

    def __init__(self, api_key: str, *, model: str, base_url: str):
        if not api_key or not api_key.strip():
            raise ValueError("expansion provider API key is required")
        if not model or not model.strip():
            raise ValueError("expansion provider model is required")
        self._api_key = api_key.strip()
        self.model = model.strip()
        self.base_url = base_url.rstrip("/")
        self._requests: list[dict] = []

    @property
    def name(self) -> str:
        return "coldstart-expand-openai-compatible"

    @staticmethod
    def _tool() -> dict:
        return {
            "type": "function",
            "function": {
                "name": "submit_exact_expansion",
                "description": "提交当前精确 block 对应的单规则 EXPAND DSL。",
                "parameters": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "schema": {"const": "coldstart.expansion-proposal/1"},
                        "action": {"const": "EXPAND"},
                        "operation": {"enum": ["open", "write", "unlink", "exec"]},
                        "target": {"type": "string", "minLength": 1},
                        "rule_uid": {"type": "string", "pattern": "^rule:"},
                        "dsl": {"type": "string", "minLength": 1},
                    },
                    "required": ["schema", "action", "operation", "target", "rule_uid", "dsl"],
                },
            },
        }

    def propose(self, expansion_request: dict) -> dict:
        skill = (ROOT / "runtime" / "EXPAND_SKILL.md").read_text(encoding="utf-8")
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": skill},
                {
                    "role": "user",
                    "content": "为下面的精确阻断生成单规则 DSL 扩权。\n"
                    + json.dumps(expansion_request, ensure_ascii=False, sort_keys=True),
                },
            ],
            "tools": [self._tool()],
            "tool_choice": {
                "type": "function",
                "function": {"name": "submit_exact_expansion"},
            },
            "temperature": 0,
            "max_tokens": 2048,
        }
        encoded = _canonical(payload)
        http_request = request.Request(
            self.base_url + "/chat/completions",
            data=encoded,
            headers={
                "Authorization": "Bearer " + self._api_key,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        started = time.monotonic()
        attempts = 0
        while True:
            attempts += 1
            try:
                with request.urlopen(http_request, timeout=60) as response:
                    raw = response.read()
                    status = response.status
                break
            except error.HTTPError as failure:
                body_bytes = failure.read()
                try:
                    body = body_bytes.decode("utf-8")[:1000]
                except UnicodeDecodeError:
                    body = "non-UTF-8 response body sha256=" + hashlib.sha256(
                        body_bytes
                    ).hexdigest()
                if failure.code not in TRANSIENT_HTTP_STATUS or attempts >= MAX_TRANSPORT_ATTEMPTS:
                    raise RuntimeError(
                        f"Expansion provider HTTP {failure.code}: {body}"
                    ) from failure
            except (error.URLError, TimeoutError, ConnectionError, OSError) as failure:
                if attempts >= MAX_TRANSPORT_ATTEMPTS:
                    reason = getattr(failure, "reason", failure)
                    raise RuntimeError(f"Expansion provider request failed: {reason}") from failure
            time.sleep(attempts)

        document = json.loads(raw)
        choices = document.get("choices") or []
        if not choices:
            raise RuntimeError("Expansion provider response did not contain choices")
        tool_calls = (choices[0].get("message") or {}).get("tool_calls") or []
        if len(tool_calls) != 1:
            raise RuntimeError("Expansion provider must emit exactly one tool call")
        function = tool_calls[0].get("function") or {}
        if function.get("name") != "submit_exact_expansion":
            raise RuntimeError("Expansion provider emitted an unexpected tool call")
        try:
            proposal = json.loads(function.get("arguments") or "{}")
        except json.JSONDecodeError as failure:
            raise ValueError("Expansion provider emitted invalid tool arguments") from failure
        self._requests.append({
            "request_index": len(self._requests),
            "http_status": status,
            "model": self.model,
            "response_model": document.get("model"),
            "request_sha256": hashlib.sha256(encoded).hexdigest(),
            "response_sha256": hashlib.sha256(raw).hexdigest(),
            "duration_ms": round((time.monotonic() - started) * 1000),
            "usage": document.get("usage", {}),
            "transport_attempts": attempts,
        })
        return proposal

    def receipt(self) -> dict:
        return {
            "provider": self.name,
            "base_url": self.base_url,
            "model": self.model,
            "request_count": len(self._requests),
            "requests": list(self._requests),
        }
