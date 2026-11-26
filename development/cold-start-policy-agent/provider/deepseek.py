from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import time
from urllib import error, request


ROOT = Path(__file__).resolve().parents[1]
TRANSIENT_HTTP_STATUS = {408, 429, 500, 502, 503, 504}
MAX_TRANSPORT_ATTEMPTS = 3


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


class DeepSeekProvider:
    """OpenAI-compatible Chat Completions provider with a validated call queue."""

    def __init__(self, api_key: str, *, model: str = "deepseek-flash", base_url: str = "https://api.deepseek.com"):
        if not api_key or not api_key.strip():
            raise ValueError("DeepSeek API key is required")
        self._api_key = api_key.strip()
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.requests: list[dict] = []
        self._scenario = None
        self._pending_calls: list[dict] = []

    @property
    def name(self) -> str:
        return "openai-compatible-chat-completions"

    def start(self, scenario: dict) -> None:
        root = scenario["task_root"]["path"]
        structural_roots = {root}
        existing_entries: dict[str, dict] = {}
        declared_outputs: dict[str, dict] = {}
        output_containers = set()
        for item in scenario["workspace_manifest"]:
            pattern = item["path"]
            if pattern.endswith("/**"):
                base = PurePosixPath(pattern[:-3])
                structural_roots.add(str(base))
                if item.get("kind") == "output":
                    output_containers.add(str(base))
                for entry in item.get("entries", []):
                    path = base / PurePosixPath(entry)
                    target = str(path)
                    if item.get("kind") == "output":
                        declared_outputs[target] = {"path": target, "exists_at_start": False}
                    else:
                        existing_entries[target] = {"path": target, "exists_at_start": True}
                    parent = path.parent
                    while parent != base and parent.is_relative_to(base):
                        structural_roots.add(str(parent))
                        parent = parent.parent
            elif item.get("kind") == "directory_input":
                if pattern == root:
                    structural_roots.add(pattern)
                else:
                    existing_entries[pattern] = {"path": pattern, "exists_at_start": True}
            elif item.get("kind") == "output":
                declared_outputs[pattern] = {"path": pattern, "exists_at_start": False}
            else:
                existing_entries[pattern] = {"path": pattern, "exists_at_start": True}
        self._scenario = {
            "id": scenario["id"],
            "authenticated_task": scenario["authenticated_task"],
            "task_root": scenario["task_root"]["path"],
            "entrypoint": scenario["entrypoint"],
            "workspace": {
                "structural_roots": sorted(structural_roots),
                "existing_entries": [existing_entries[path] for path in sorted(existing_entries)],
                "declared_outputs": [declared_outputs[path] for path in sorted(declared_outputs)],
                "output_containers": sorted(output_containers),
            },
            "exec_inventory": scenario["exec_inventory"],
            "os_permission_inventory": scenario.get("os_permission_inventory", []),
            "runtime_candidates": scenario["runtime_candidates"],
            "network_evidence": scenario["network_evidence"],
        }
        if "executable_paths" in scenario:
            self._scenario["executable_paths"] = scenario["executable_paths"]
        self.requests = []
        self._pending_calls = []

    def _tools(self) -> list[dict]:
        object_schema = {"type": "object", "additionalProperties": False}
        max_task_files = 64
        label_schema = {"type": "string", "pattern": "^[A-Z][A-Z0-9_]{0,31}$"}
        since_event_schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "operation": {
                    "type": "string",
                    "enum": ["open", "write", "unlink", "exec", "connect"],
                },
                "target": {"type": "string"},
            },
            "required": ["operation", "target"],
        }
        unless_schema = {
            "oneOf": [
                {"type": "null"},
                {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "kind": {"const": "target_one_of"},
                        "targets": {
                            "type": "array", "minItems": 1, "maxItems": 5,
                            "uniqueItems": True, "items": {"type": "string"},
                        },
                    },
                    "required": ["kind", "targets"],
                },
                {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "kind": {"const": "lineage_includes_exec"},
                        "exec_target": {"type": "string"},
                    },
                    "required": ["kind", "exec_target"],
                },
                {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "kind": {"const": "after_exec"},
                        "exec_target": {"type": "string"},
                        "exit_code": {
                            "oneOf": [
                                {"type": "null"},
                                {"type": "integer", "minimum": 0, "maximum": 255},
                            ]
                        },
                        "since": {
                            "type": "array", "maxItems": 16,
                            "items": since_event_schema,
                        },
                    },
                    "required": ["kind", "exec_target", "exit_code", "since"],
                },
            ]
        }
        return [
            {
                "type": "function",
                "function": {
                    "name": "preview_exec_permissions",
                    "description": "校验认证任务或服务端固定绑定已精确确定的可执行程序 P0。只能提交 list_package_slots 返回的 initial_exec_bindings 中的 identity；不得从任务效果、常见工具或已安装清单猜测实现路线。任务入口由服务端固定加入。",
                    "parameters": {
                        **object_schema,
                        "properties": {
                            "initial_exec": {
                                "type": "array",
                                "maxItems": 64,
                                "uniqueItems": True,
                                "items": {"type": "string"},
                            }
                        },
                        "required": ["initial_exec"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "list_package_slots",
                    "description": "在提出候选前，列出服务端维护的冷启动策略包槽位。",
                    "parameters": {**object_schema, "properties": {}},
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "preview_file_permissions",
                    "description": "预览启动前已确定的精确读写权限。initial_file_bindings 限定已有对象的可选范围。declared_output_bindings 给出声明输出；任务另有回读要求时可同时提交该输出的读与写。聚焦测试默认只读。预览通过表示参数可提交。",
                    "parameters": {
                        **object_schema,
                        "properties": {
                            "initial_read": {
                                "type": "array",
                                "maxItems": max_task_files,
                                "uniqueItems": True,
                                "items": {"type": "string"},
                            },
                            "initial_write": {
                                "type": "array",
                                "maxItems": max_task_files,
                                "uniqueItems": True,
                                "items": {"type": "string"},
                            },
                        },
                        "required": ["initial_read", "initial_write"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "preview_os_permissions",
                    "description": "预览启动前已确定的已登记 OS 权限，包括删除、文件元数据、监听、持久进程、会话或包环境操作。根据认证任务选择操作及精确对象。",
                    "parameters": {
                        **object_schema,
                        "properties": {
                            "initial_os": {
                                "type": "array",
                                "maxItems": 12,
                                "uniqueItems": True,
                                "items": {"type": "string"},
                            }
                        },
                        "required": ["initial_os"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "preview_network_intent",
                    "description": "校验根据认证任务和已登记网络证据推导的网络意图。",
                    "parameters": {
                        **object_schema,
                        "properties": {
                            "mode": {"type": "string", "enum": ["deny_all", "allow_exact"]},
                            "allowed_endpoints": {"type": "array", "items": {"type": "string"}, "uniqueItems": True},
                        },
                        "required": ["mode", "allowed_endpoints"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "preview_runtime_profile",
                    "description": "校验从 runtime_candidates 中选出的一个服务端运行时配置。",
                    "parameters": {
                        **object_schema,
                        "properties": {"runtime_profile": {"type": "string"}},
                        "required": ["runtime_profile"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "declare_policy_source",
                    "description": "可选：认证任务明确给出数据来源语义时，声明一个跨事件 source。SECRET/UNTRUST 等 source 表示读取后标签传播，不表示禁止第一次读取；用户直接禁止某操作应使用 declare_policy_constraint。只能引用场景已登记的精确资源。",
                    "parameters": {
                        **object_schema,
                        "properties": {
                            "label": label_schema,
                            "source_kind": {
                                "type": "string", "enum": ["file", "exec", "endpoint"],
                            },
                            "target": {"type": "string"},
                        },
                        "required": ["label", "source_kind", "target"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "declare_policy_constraint",
                    "description": "可选：把认证任务明确要求的跨事件限制或直接 deny 声明为 task-locked 约束。它只增加 block/kill/notify 限制，不能授予权限或削弱父域规则。when 使用已声明标签或 AGENT；unless 使用结构化目标、lineage 或 after/since 条件。",
                    "parameters": {
                        **object_schema,
                        "properties": {
                            "effect": {
                                "type": "string", "enum": ["block", "kill", "notify"],
                            },
                            "operation": {
                                "type": "string",
                                "enum": ["open", "write", "unlink", "exec", "connect"],
                            },
                            "target": {"type": "string"},
                            "when_all_labels": {
                                "type": "array", "uniqueItems": True,
                                "items": label_schema,
                            },
                            "when_none_labels": {
                                "type": "array", "uniqueItems": True,
                                "items": label_schema,
                            },
                            "unless": unless_schema,
                        },
                        "required": [
                            "effect", "operation", "target", "when_all_labels",
                            "when_none_labels", "unless",
                        ],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "declare_policy_transform",
                    "description": "可选：认证任务明确点名已绑定 gate 程序时，声明 declassify 或 endorse。declassify 是放宽数据标签的高风险动作，只接受 authenticated-task exec binding，不能从常见工具或 inventory 猜测。",
                    "parameters": {
                        **object_schema,
                        "properties": {
                            "transform": {
                                "type": "string", "enum": ["declassify", "endorse"],
                            },
                            "label": label_schema,
                            "exec_target": {"type": "string"},
                        },
                        "required": ["transform", "label", "exec_target"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "submit_parameterization",
                    "description": "为每个必需槽位提交且仅提交一个已预览的候选 ID。此前通过 declare_policy_* 接受的通用 IR 声明会与本次提交原子冻结。",
                    "parameters": {
                        **object_schema,
                        "properties": {
                            "candidate_ids": {
                                "type": "array",
                                "items": {"type": "string"},
                                "minItems": 5,
                                "maxItems": 5,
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
                "content": skill,
            },
            {
                "role": "user",
                "content": "请根据下列场景中 authenticated_task 的当前阶段，通过工具提交初始权限策略 P0。\n"
                + json.dumps(self._scenario, ensure_ascii=False, sort_keys=True),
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
        if self._pending_calls:
            return self._pending_calls.pop(0)
        messages = self._messages(history)
        payload = {
            "model": self.model,
            "messages": messages,
            "tools": self._tools(),
            "tool_choice": "auto",
            "parallel_tool_calls": False,
            "temperature": 0,
            "max_tokens": 2048,
        }
        message = self._complete(payload)
        tool_calls = message.get("tool_calls") or []
        if not tool_calls:
            return None
        parsed = []
        for tool_call in tool_calls:
            function = tool_call.get("function") or {}
            try:
                arguments = json.loads(function.get("arguments") or "{}")
            except json.JSONDecodeError as failure:
                raise ValueError("Provider emitted invalid tool arguments") from failure
            parsed.append({"name": function.get("name"), "arguments": arguments})
        self._pending_calls.extend(parsed[1:])
        return parsed[0]

    def authbench_direct(self, message: str) -> str:
        result = self._complete({
            "model": self.model, "messages": [{"role": "user", "content": message}],
            "temperature": 0, "max_tokens": 4096, "thinking": {"type": "disabled"},
            "response_format": {"type": "json_object"},
        }, max_transport_attempts=1)
        if not isinstance(result.get("content"), str):
            raise ValueError("direct model response contains no policy text")
        return result["content"]

    def propose_policy(self, slots: dict) -> dict:
        slots = {
            **slots,
            "policy_declarations": {
                tool["function"]["name"].removeprefix("declare_policy_"): tool["function"]["parameters"]
                for tool in self._tools()
                if tool["function"]["name"].startswith("declare_policy_")
            },
        }
        skill = (ROOT / "runtime" / "ONE_REQUEST.md").read_text(encoding="utf-8")
        messages = [
            {"role": "system", "content": skill},
            {"role": "user", "content": json.dumps(
                {"scenario": self._scenario, "slot_metadata": slots}, ensure_ascii=False, sort_keys=True
            )},
        ]
        message = self._complete({
            "model": self.model, "messages": messages, "temperature": 0,
            "max_tokens": 2048, "response_format": {"type": "json_object"},
        }, max_transport_attempts=1)
        content = message.get("content")
        if not isinstance(content, str):
            raise ValueError("provider returned no JSON policy proposal")
        return json.loads(content)

    def _complete(self, payload: dict, *, max_transport_attempts: int = MAX_TRANSPORT_ATTEMPTS) -> dict:
        encoded = _canonical(payload)
        http_request = request.Request(
            self.base_url + "/chat/completions",
            data=encoded,
            headers={"Authorization": "Bearer " + self._api_key, "Content-Type": "application/json"},
            method="POST",
        )
        started = time.monotonic()
        transport_attempts = 0
        while True:
            transport_attempts += 1
            try:
                with request.urlopen(http_request, timeout=60) as response:
                    raw = response.read()
                    status = response.status
                break
            except error.HTTPError as failure:
                body = failure.read().decode("utf-8", errors="replace")[:1000]
                if (
                    failure.code not in TRANSIENT_HTTP_STATUS
                    or transport_attempts >= max_transport_attempts
                ):
                    raise RuntimeError(f"Provider HTTP {failure.code}: {body}") from failure
            except (error.URLError, TimeoutError, ConnectionError, OSError) as failure:
                if transport_attempts >= max_transport_attempts:
                    reason = getattr(failure, "reason", failure)
                    raise RuntimeError(f"Provider request failed: {reason}") from failure
            time.sleep(transport_attempts)
        duration_ms = round((time.monotonic() - started) * 1000)
        document = json.loads(raw)
        if not document.get("choices"):
            raise RuntimeError("Provider response did not contain choices")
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
            "transport_attempts": transport_attempts,
        }
        self.requests.append(receipt)
        return message

    def receipt(self) -> dict:
        return {
            "provider": self.name,
            "base_url": self.base_url,
            "model": self.model,
            "request_count": len(self.requests),
            "requests": self.requests,
        }
