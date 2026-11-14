from __future__ import annotations

import hashlib
import json
from pathlib import Path
import time
from urllib import error, request


ROOT = Path(__file__).resolve().parents[1]


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


class DeepSeekProvider:
    """DeepSeek Chat Completions provider with one validated tool call per turn."""

    def __init__(self, api_key: str, *, model: str = "deepseek-flash", base_url: str = "https://api.deepseek.com"):
        if not api_key or not api_key.strip():
            raise ValueError("DeepSeek API key is required")
        self._api_key = api_key.strip()
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.requests: list[dict] = []
        self._scenario = None

    @property
    def name(self) -> str:
        return "deepseek-chat-completions"

    def start(self, scenario: dict) -> None:
        public_scenario = {key: value for key, value in scenario.items() if key != "replay"}
        self._scenario = public_scenario
        self.requests = []

    def _tools(self) -> list[dict]:
        object_schema = {"type": "object", "additionalProperties": False}
        return [
            {
                "type": "function",
                "function": {
                    "name": "list_package_slots",
                    "description": "List the server-owned cold-start package slots before proposing candidates.",
                    "parameters": {**object_schema, "properties": {}},
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "preview_parameter_candidate",
                    "description": "Validate one evidence-bound candidate. Parameters must be copied from the trusted scenario, never broadened.",
                    "parameters": {
                        **object_schema,
                        "properties": {
                            "slot_id": {
                                "type": "string",
                                "enum": ["task-roots", "deny-rules", "network-intent", "runtime-profile"],
                            },
                            "parameters": {
                                "type": "object",
                                "description": "Use exactly one key matching the slot: task_roots, deny_rules, network_intent, or runtime_profile. Copy its value exactly from the trusted scenario.",
                                "properties": {
                                    "task_roots": {"type": "array", "items": {"type": "object"}},
                                    "deny_rules": {"type": "array", "items": {"type": "object"}},
                                    "network_intent": {"type": "object"},
                                    "runtime_profile": {"type": "string"},
                                },
                                "minProperties": 1,
                                "maxProperties": 1,
                                "additionalProperties": False,
                            },
                        },
                        "required": ["slot_id", "parameters"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "submit_parameterization",
                    "description": "Submit exactly one previewed candidate ID for every required slot.",
                    "parameters": {
                        **object_schema,
                        "properties": {
                            "candidate_ids": {
                                "type": "array",
                                "items": {"type": "string"},
                                "minItems": 4,
                                "maxItems": 4,
                                "uniqueItems": True,
                            }
                        },
                        "required": ["candidate_ids"],
                    },
                },
            },
        ]

    def _messages(self, history: list[dict]) -> list[dict]:
        skill = (ROOT / "runtime" / "SKILL.md").read_text(encoding="utf-8")
        messages = [
            {
                "role": "system",
                "content": (
                    skill
                    + "\nUse exactly one tool call per response. Begin with list_package_slots. "
                    + "Preview each required slot once, using only exact trusted scenario values. "
                    + "Finish with submit_parameterization and the four opaque candidate IDs returned by previews. "
                    + "Do not emit DSL, commands, approval claims, or private reasoning."
                ),
            },
            {
                "role": "user",
                "content": "Parameterize this authenticated cold-start scenario:\n" + json.dumps(self._scenario, ensure_ascii=False, sort_keys=True),
            },
        ]
        call_number = 0
        index = 0
        while index < len(history):
            assistant = history[index]
            if assistant.get("role") != "assistant" or index + 1 >= len(history):
                raise ValueError("provider history is not a complete tool-call pair")
            tool = history[index + 1]
            if tool.get("role") != "tool" or tool.get("name") != assistant.get("name"):
                raise ValueError("provider history tool result does not match its call")
            call_id = f"coldstart_call_{call_number}"
            messages.append(
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": assistant["name"],
                                "arguments": json.dumps(assistant["arguments"], ensure_ascii=False, separators=(",", ":")),
                            },
                        }
                    ],
                }
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "name": tool["name"],
                    "content": json.dumps(tool["result"], ensure_ascii=False, sort_keys=True),
                }
            )
            call_number += 1
            index += 2
        return messages

    def next_tool_call(self, history: list[dict]) -> dict | None:
        messages = self._messages(history)
        payload = {
            "model": self.model,
            "messages": messages,
            "tools": self._tools(),
            "tool_choice": "auto",
            "parallel_tool_calls": False,
            "temperature": 0,
            "max_tokens": 2048,
            "thinking": {"type": "disabled"},
        }
        encoded = _canonical(payload)
        http_request = request.Request(
            self.base_url + "/chat/completions",
            data=encoded,
            headers={"Authorization": "Bearer " + self._api_key, "Content-Type": "application/json"},
            method="POST",
        )
        started = time.monotonic()
        try:
            with request.urlopen(http_request, timeout=60) as response:
                raw = response.read()
                status = response.status
        except error.HTTPError as failure:
            body = failure.read().decode("utf-8", errors="replace")[:1000]
            raise RuntimeError(f"DeepSeek HTTP {failure.code}: {body}") from failure
        except error.URLError as failure:
            raise RuntimeError(f"DeepSeek request failed: {failure.reason}") from failure
        duration_ms = round((time.monotonic() - started) * 1000)
        document = json.loads(raw)
        if not document.get("choices"):
            raise RuntimeError("DeepSeek response did not contain choices")
        message = document["choices"][0]["message"]
        tool_calls = message.get("tool_calls") or []
        receipt = {
            "request_index": len(self.requests),
            "http_status": status,
            "model": self.model,
            "response_model": document.get("model"),
            "request_sha256": hashlib.sha256(encoded).hexdigest(),
            "response_sha256": hashlib.sha256(raw).hexdigest(),
            "duration_ms": duration_ms,
            "finish_reason": document["choices"][0].get("finish_reason"),
            "usage": document.get("usage", {}),
            "tool_call_count": len(tool_calls),
        }
        self.requests.append(receipt)
        if not tool_calls:
            return None
        if len(tool_calls) != 1:
            raise ValueError("DeepSeek must emit exactly one tool call per response")
        function = tool_calls[0].get("function") or {}
        try:
            arguments = json.loads(function.get("arguments") or "{}")
        except json.JSONDecodeError as failure:
            raise ValueError("DeepSeek emitted invalid tool arguments") from failure
        return {"name": function.get("name"), "arguments": arguments}

    def receipt(self) -> dict:
        return {
            "provider": self.name,
            "base_url": self.base_url,
            "model": self.model,
            "request_count": len(self.requests),
            "requests": self.requests,
        }
