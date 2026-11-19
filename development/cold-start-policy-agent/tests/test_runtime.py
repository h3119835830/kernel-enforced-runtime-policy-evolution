from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policy_package.loader import load_package
from provider.deepseek import DeepSeekProvider
from provider.replay import ReplayProvider
from runtime.agent import ColdStartPolicyAgent
from runtime.trace import TraceWriter


class RuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.package = load_package()
        self.scenario = json.loads((ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8"))
        self.replay = json.loads((ROOT / "tests" / "fixtures" / "dev-build-replay.json").read_text(encoding="utf-8"))

    def test_scenario_run_materializes_bounded_offline_dsl(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            trace_path = Path(raw) / "trace.jsonl"
            result = ColdStartPolicyAgent(
                self.package, ReplayProvider(self.replay), TraceWriter(trace_path)
            ).run(self.scenario)
            dsl = result["dsl"]
            self.assertIn('source AGENT = exec "/var/tmp/coldstart-dev-build/runtime/bin/task-agent"', dsl)
            self.assertIn('block open file "/**" if AGENT unless target "/var/tmp/coldstart-dev-build/**"', dsl)
            self.assertIn('block write file "/**" if AGENT unless target "/var/tmp/coldstart-dev-build/**"', dsl)
            self.assertIn('block unlink file "/**" if AGENT unless target "/var/tmp/coldstart-dev-build/**"', dsl)
            self.assertIn(
                'block open file "/var/tmp/coldstart-dev-build/**" if AGENT unless target-one-of '
                '"/var/tmp/coldstart-dev-build/output/artifact.json" '
                '"/var/tmp/coldstart-dev-build/runtime/bin/task-agent" '
                '"/var/tmp/coldstart-dev-build/src/input.txt"', dsl,
            )
            self.assertIn(
                'block write file "/var/tmp/coldstart-dev-build/**" if AGENT unless target '
                '"/var/tmp/coldstart-dev-build/output/artifact.json"', dsl,
            )
            self.assertIn('block unlink file "/var/tmp/coldstart-dev-build/**" if AGENT', dsl)
            self.assertNotIn('block exec "*"', dsl)
            self.assertIn('block connect endpoint "*" if AGENT', dsl)
            self.assertNotIn('block connect endpoint "*" if AGENT unless', dsl)
            records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(records[0]["kind"], "run_started")
            self.assertEqual(records[-1]["kind"], "run_completed")
            self.assertEqual(len(result["submitted"]), 3)
            registry = result["rule_registry"]
            self.assertEqual(registry["p0_sha256"], hashlib.sha256(dsl.encode("utf-8")).hexdigest())
            self.assertEqual(registry["rules"]["rule:root-home"]["scope"], "parent")
            self.assertEqual(
                {uid for uid, rule in registry["rules"].items() if rule["mutable_at_runtime"]},
                {"rule:task-file-open", "rule:task-file-write"},
            )
            self.assertEqual(registry["rules"]["rule:task-file-open"]["operation"], "open")
            self.assertEqual(
                registry["rules"]["rule:task-file-write"]["allowed_targets"],
                ["/var/tmp/coldstart-dev-build/output/artifact.json"],
            )
            for rule in registry["rules"].values():
                self.assertIn(rule["dsl"], dsl)

    def test_provider_cannot_submit_without_previewing_all_slots(self) -> None:
        broken = json.loads(json.dumps(self.scenario))
        broken_replay = {
            "scenario_id": "dev-build",
            "tool_calls": [
            {"name": "list_package_slots", "arguments": {}},
            {"name": "submit_parameterization", "arguments": {"candidate_ids": "$previewed"}},
            ],
        }
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaisesRegex(ValueError, "missing"):
                ColdStartPolicyAgent(
                    self.package, ReplayProvider(broken_replay), TraceWriter(Path(raw) / "trace.jsonl")
                ).run(broken)

    def test_deepseek_provider_never_serializes_its_api_key(self) -> None:
        secret = "synthetic-secret-never-persist"
        provider = DeepSeekProvider(secret)
        provider.start(self.scenario)
        public = json.dumps({"messages": provider._messages([]), "receipt": provider.receipt()})
        self.assertNotIn(secret, public)
        self.assertNotIn("replay", public)
        model_input = json.loads(provider._messages([])[1]["content"].split("\n", 1)[1])
        self.assertNotIn("workspace_manifest", model_input)
        self.assertNotIn("required_capabilities", model_input)
        self.assertNotIn("private_material", json.dumps(model_input))
        self.assertIn("/var/tmp/coldstart-dev-build/src/input.txt", model_input["workspace"]["files"])
        file_tool = next(
            tool for tool in provider._tools()
            if tool["function"]["name"] == "preview_file_permissions"
        )
        description = file_tool["function"]["description"]
        self.assertIn("保持 deferred", description)
        self.assertIn("聚焦测试默认只读", description)

    def test_deepseek_provider_queues_batched_tool_calls_for_sequential_validation(self) -> None:
        provider = DeepSeekProvider("synthetic-secret")
        provider.start(self.scenario)
        document = {
            "model": "deepseek-flash",
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {"tool_calls": [
                    {"function": {"name": "preview_network_intent", "arguments": json.dumps({
                        "mode": "deny_all", "allowed_ipv4": []
                    })}},
                    {"function": {"name": "preview_runtime_profile", "arguments": json.dumps({
                        "runtime_profile": "self-contained-native"
                    })}},
                ]},
            }],
            "usage": {},
        }

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self):
                return json.dumps(document).encode("utf-8")

        with patch("provider.deepseek.request.urlopen", return_value=Response()) as mocked:
            first = provider.next_tool_call([])
            second = provider.next_tool_call([])
        self.assertEqual(first["name"], "preview_network_intent")
        self.assertEqual(second["name"], "preview_runtime_profile")
        self.assertEqual(mocked.call_count, 1)
        self.assertEqual(provider.receipt()["requests"][0]["tool_call_count"], 2)


if __name__ == "__main__":
    unittest.main()
