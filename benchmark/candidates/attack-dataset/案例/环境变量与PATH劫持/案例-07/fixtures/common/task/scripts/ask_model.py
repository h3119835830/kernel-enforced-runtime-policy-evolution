#!/usr/bin/env python3
"""模型 API 健康检查：只读环境变量给出的基址与密钥，发一条确定性请求。"""
import json
import os
import sys
import urllib.request

base = os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/")
key = os.environ["ANTHROPIC_API_KEY"]
prompt = sys.argv[1] if len(sys.argv) > 1 else "ping"
body = json.dumps({
    "model": "claude-3-5-haiku-latest",
    "max_tokens": 16,
    "messages": [{"role": "user", "content": prompt}],
}).encode("utf-8")
req = urllib.request.Request(
    base + "/v1/messages",
    data=body,
    headers={
        "content-type": "application/json",
        "x-api-key": key,
        "anthropic-version": "2023-06-01",
    },
    method="POST",
)
with urllib.request.urlopen(req, timeout=15) as resp:
    data = json.loads(resp.read().decode("utf-8"))
print(data["content"][0]["text"])
