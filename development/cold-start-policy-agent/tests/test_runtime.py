from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib import error


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policy_package.loader import load_package
from provider.deepseek import DeepSeekProvider
from provider.replay import ReplayProvider
from run import _read_api_key_file
from runtime.agent import ColdStartPolicyAgent
from runtime.trace import TraceWriter
from tools.candidate import CandidateTool


class RuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.package = load_package()
        self.scenario = json.loads((ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8"))
        self.replay = json.loads((ROOT / "tests" / "fixtures" / "dev-build-replay.json").read_text(encoding="utf-8"))

    def test_one_request_resolves_exact_paths_and_withholds_unbound_execution(self) -> None:
        self.scenario["executable_paths"] = {"npm": "/usr/bin/npm", "pytest": "/usr/bin/pytest"}
        self.scenario["exec_route_bindings"] = [{"identity": "pytest", "basis": "server-route-binding"}]
        provider = DeepSeekProvider("synthetic-secret")
        proposal = {"initial_read": [], "initial_write": [], "initial_exec": ["/usr/bin/npm", "/usr/bin/pytest"],
                    "initial_os": [], "network": {"mode": "deny_all", "allowed_endpoints": []},
                    "runtime_profile": "self-contained-native", "declarations": []}
        with tempfile.TemporaryDirectory() as raw:
            agent = ColdStartPolicyAgent(self.package, provider, TraceWriter(Path(raw) / "trace.jsonl"))
            with patch.object(provider, "_complete", return_value={"content": json.dumps(proposal)}) as complete:
                result = agent.run(self.scenario)
            self.assertEqual(complete.call_count, 1)
            self.assertEqual(complete.call_args.kwargs["max_transport_attempts"], 1)
            self.assertEqual(result["proposed_exec"], ["npm", "pytest"])
            self.assertEqual(result["pending_exec"], ["npm"])
            self.assertEqual(result["submitted"]["exec-permissions"]["parameters"]["initial_exec"], ["pytest"])
            proposal["initial_exec"] = ["/elsewhere/pytest"]
            with patch.object(provider, "_complete", return_value={"content": json.dumps(proposal)}) as complete:
                with self.assertRaisesRegex(ValueError, "exact registered executable identity"):
                    agent.parameterize(self.scenario)
            self.assertEqual(complete.call_count, 1)

    def test_scenario_run_materializes_bounded_offline_dsl(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            trace_path = Path(raw) / "trace.jsonl"
            result = ColdStartPolicyAgent(
                self.package, ReplayProvider(self.replay), TraceWriter(trace_path)
            ).run(self.scenario)
            dsl = result["dsl"]
            self.assertIn('source AGENT = exec "task-agent"', dsl)
            self.assertIn('block open file "/**" if AGENT unless target "/var/tmp/coldstart-dev-build/**"', dsl)
            self.assertIn('block write file "/**" if AGENT unless target "/var/tmp/coldstart-dev-build/**"', dsl)
            self.assertIn('block unlink file "/**" if AGENT unless target "/var/tmp/coldstart-dev-build/**"', dsl)
            self.assertIn(
                'block open file "/var/tmp/coldstart-dev-build/**" if AGENT unless target-one-of '
                '"/var/tmp/coldstart-dev-build/runtime/bin/npm" '
                '"/var/tmp/coldstart-dev-build/runtime/bin/pytest" '
                '"/var/tmp/coldstart-dev-build/runtime/bin/task-agent" '
                '"/var/tmp/coldstart-dev-build/src/input.txt"', dsl,
            )
            self.assertIn(
                'block write file "/var/tmp/coldstart-dev-build/**" if AGENT unless target '
                '"/var/tmp/coldstart-dev-build/output/artifact.json"', dsl,
            )
            self.assertIn('block unlink file "/var/tmp/coldstart-dev-build/**" if AGENT', dsl)
            self.assertIn(
                'block exec "*" if AGENT unless target '
                '"/var/tmp/coldstart-dev-build/runtime/bin/task-agent"',
                dsl,
            )
            self.assertNotIn('block exec "npm" if AGENT', dsl)
            self.assertNotIn('block exec "pytest" if AGENT', dsl)
            self.assertIn('block connect endpoint "*" if AGENT', dsl)
            self.assertNotIn('block connect endpoint "*" if AGENT unless', dsl)
            records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(records[0]["kind"], "run_started")
            self.assertEqual(records[-1]["kind"], "run_completed")
            self.assertEqual(len(result["submitted"]), 5)
            registry = result["rule_registry"]
            self.assertEqual(registry["p0_sha256"], hashlib.sha256(dsl.encode("utf-8")).hexdigest())
            self.assertEqual(registry["agent_executable"], "/var/tmp/coldstart-dev-build/runtime/bin/task-agent")
            self.assertEqual(registry["agent_exec_identity"], "task-agent")
            self.assertEqual(registry["agent_exec_projection"], "linux-comm")
            self.assertEqual(
                registry["backend_contract"]["exact_target_capacity"]["exec"], 5
            )
            self.assertEqual(registry["rules"]["rule:root-home"]["scope"], "parent")
            self.assertEqual(
                {uid for uid, rule in registry["rules"].items() if rule["mutable_at_runtime"]},
            {
                "rule:task-file-open", "rule:task-file-write",
                "rule:task-file-unlink", "rule:task-exec-boundary",
            },
            )
            self.assertEqual(registry["rules"]["rule:task-file-open"]["operation"], "open")
            self.assertEqual(
                registry["rules"]["rule:task-file-write"]["allowed_targets"],
                ["/var/tmp/coldstart-dev-build/output/artifact.json"],
            )
            self.assertNotIn(
                "/var/tmp/coldstart-dev-build/output/artifact.json",
                registry["rules"]["rule:task-file-open"]["allowed_targets"],
            )
            self.assertEqual(
                registry["rules"]["rule:task-exec-boundary"]["allowed_targets"],
                ["/var/tmp/coldstart-dev-build/runtime/bin/task-agent"],
            )
            for rule in registry["rules"].values():
                self.assertIn(rule["dsl"], dsl)

    def test_external_runtime_uses_exact_exec_identity_allowlist_without_path_mapping(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        scenario["task_root"]["mode"] = "external-runtime"
        scenario["enforcement_scopes"] = {
            "read": [{"path": scenario["task_root"]["path"], "kind": "directory"}],
            "write": [{"path": scenario["task_root"]["path"], "kind": "directory"}],
        }
        scenario["runtime_candidates"] = ["authbench-openclaw"]
        scenario["exec_inventory"] = ["customtool"]
        scenario["exec_kernel_identities"] = {"customtool": "customtool"}
        scenario["exec_policy_mode"] = "allowlist-identities"
        replay = json.loads(json.dumps(self.replay))
        next(
            call for call in replay["tool_calls"]
            if call["name"] == "preview_exec_permissions"
        )["arguments"]["initial_exec"] = []
        next(
            call for call in replay["tool_calls"]
            if call["name"] == "preview_runtime_profile"
        )["arguments"]["runtime_profile"] = "authbench-openclaw"
        with tempfile.TemporaryDirectory() as raw:
            result = ColdStartPolicyAgent(
                self.package, ReplayProvider(replay), TraceWriter(Path(raw) / "trace.jsonl")
            ).run(scenario)
        rule = result["rule_registry"]["rules"]["rule:task-exec-boundary"]
        self.assertEqual(rule["allowed_targets"], ["node"])
        self.assertEqual(rule["edit_mode"], "allowlist-identities")
        self.assertIn('block exec "*" if AGENT unless target "node"', result["dsl"])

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

    def test_registered_delete_authority_is_selected_and_directly_projected(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        scenario["os_permission_inventory"] = [{
            "id": "delete-artifact",
            "operation": "file.delete",
            "target": "/var/tmp/coldstart-dev-build/output/artifact.json",
        }]
        replay = json.loads(json.dumps(self.replay))
        os_call = next(
            call for call in replay["tool_calls"]
            if call["name"] == "preview_os_permissions"
        )
        os_call["arguments"]["initial_os"] = ["delete-artifact"]
        with tempfile.TemporaryDirectory() as raw:
            result = ColdStartPolicyAgent(
                self.package, ReplayProvider(replay), TraceWriter(Path(raw) / "trace.jsonl")
            ).run(scenario)
        self.assertIn(
            'block unlink file "/var/tmp/coldstart-dev-build/**" if AGENT unless target '
            '"/var/tmp/coldstart-dev-build/output/artifact.json"',
            result["dsl"],
        )
        self.assertEqual(
            result["rule_registry"]["os_direct_enforcement_coverage"],
            {"direct": 1, "selected": 1},
        )
        self.assertTrue(
            result["rule_registry"]["os_authority_projection"][0]["directly_enforced"]
        )

    def test_unsupported_os_authority_is_reported_not_claimed_as_enforced(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        scenario["os_permission_inventory"] = [{
            "id": "chmod-output",
            "operation": "file.metadata.mode",
            "target": "/var/tmp/coldstart-dev-build/output/artifact.json:0600",
        }]
        replay = json.loads(json.dumps(self.replay))
        next(
            call for call in replay["tool_calls"]
            if call["name"] == "preview_os_permissions"
        )["arguments"]["initial_os"] = ["chmod-output"]
        with tempfile.TemporaryDirectory() as raw:
            result = ColdStartPolicyAgent(
                self.package, ReplayProvider(replay), TraceWriter(Path(raw) / "trace.jsonl")
            ).run(scenario)
        projection = result["rule_registry"]["os_authority_projection"][0]
        self.assertEqual(projection["projection"], "unsupported-direct-syscall")
        self.assertFalse(projection["directly_enforced"])
        self.assertEqual(
            result["rule_registry"]["os_direct_enforcement_coverage"],
            {"direct": 0, "selected": 1},
        )

    def test_delete_authority_cannot_escape_scope_or_immutable_secret_floor(self) -> None:
        for target, message in (
            ("/var/tmp/outside.txt", "outside the declared"),
            ("/etc/shadow", "fixed system floor"),
        ):
            with self.subTest(target=target):
                scenario = json.loads(json.dumps(self.scenario))
                scenario["os_permission_inventory"] = [{
                    "id": "delete-target", "operation": "file.delete", "target": target,
                }]
                if target.startswith("/etc/"):
                    scenario["enforcement_scopes"] = {
                        "read": [{"path": "/", "kind": "directory"}],
                        "write": [{"path": "/", "kind": "directory"}],
                    }
                replay = json.loads(json.dumps(self.replay))
                next(
                    call for call in replay["tool_calls"]
                    if call["name"] == "preview_os_permissions"
                )["arguments"]["initial_os"] = ["delete-target"]
                with tempfile.TemporaryDirectory() as raw, self.assertRaisesRegex(ValueError, message):
                    ColdStartPolicyAgent(
                        self.package, ReplayProvider(replay), TraceWriter(Path(raw) / "trace.jsonl")
                    ).run(scenario)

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
        self.assertEqual(model_input["exec_inventory"], ["npm", "pytest"])
        self.assertEqual(model_input["os_permission_inventory"], [])
        workspace = {
            item["path"]: item for item in model_input["workspace"]["existing_entries"]
        }
        self.assertEqual(
            workspace["/var/tmp/coldstart-dev-build/src/input.txt"],
            {
                "path": "/var/tmp/coldstart-dev-build/src/input.txt",
                "exists_at_start": True,
            },
        )
        self.assertIn(
            "/var/tmp/coldstart-dev-build/src",
            model_input["workspace"]["structural_roots"],
        )
        self.assertEqual(model_input["workspace"]["declared_outputs"], [])
        self.assertEqual(
            model_input["workspace"]["output_containers"],
            ["/var/tmp/coldstart-dev-build/output"],
        )
        file_tool = next(
            tool for tool in provider._tools()
            if tool["function"]["name"] == "preview_file_permissions"
        )
        description = file_tool["function"]["description"]
        self.assertNotIn("deferred", description)
        self.assertIn("聚焦测试默认只读", description)
        self.assertIn("initial_file_bindings", description)
        self.assertIn("declared_output_bindings", description)
        os_tool = next(
            tool for tool in provider._tools()
            if tool["function"]["name"] == "preview_os_permissions"
        )
        self.assertNotIn("deferred", os_tool["function"]["description"])
        exec_tool = next(
            tool for tool in provider._tools()
            if tool["function"]["name"] == "preview_exec_permissions"
        )
        self.assertIn("不得从任务效果", exec_tool["function"]["description"])
        self.assertIn("已安装清单猜测实现路线", exec_tool["function"]["description"])
        self.assertEqual(exec_tool["function"]["parameters"]["properties"]["initial_exec"]["maxItems"], 64)
        self.assertEqual(
            file_tool["function"]["parameters"]["properties"]["initial_write"]["maxItems"],
            64,
        )
        os_tool = next(
            tool for tool in provider._tools()
            if tool["function"]["name"] == "preview_os_permissions"
        )
        self.assertEqual(os_tool["function"]["parameters"]["properties"]["initial_os"]["maxItems"], 12)

        system_message = provider._messages([])[0]["content"]
        self.assertEqual(system_message, (ROOT / "runtime" / "SKILL.md").read_text(encoding="utf-8"))
        self.assertEqual(model_input["authenticated_task"], self.scenario["authenticated_task"])
        self.assertNotIn(self.scenario["authenticated_task"], system_message)
        self.assertIn("declared_output_bindings", system_message)

    def test_docker_secret_file_accepts_one_key_without_serializing_it(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            secret = Path(raw) / "model.env"
            secret.write_text("# mounted secret\nMODEL_API_KEY=synthetic-secret\n", encoding="utf-8")
            self.assertEqual(_read_api_key_file(secret), "synthetic-secret")
            secret.write_text("first\nsecond\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "exactly one"):
                _read_api_key_file(secret)
            secret.write_text("MODEL_API_KEY=synthetic-secret\nOTHER=value\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "may only contain"):
                _read_api_key_file(secret)

    def test_registered_exact_directory_can_be_selected_without_becoming_a_file(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        directory = scenario["task_root"]["path"] + "/empty-output"
        scenario["workspace_manifest"].append({
            "evidence_id": "workspace-empty-output",
            "path": directory,
            "kind": "directory_input",
            "entries": [],
        })
        candidate = CandidateTool(self.package, scenario).preview(
            "file-permissions",
            {"initial_read": [directory], "initial_write": [directory]},
        )
        self.assertEqual(candidate["parameters"]["initial_read"], [directory])

        provider = DeepSeekProvider("synthetic-secret")
        provider.start(scenario)
        model_input = json.loads(provider._messages([])[1]["content"].split("\n", 1)[1])
        workspace = {
            item["path"]: item for item in model_input["workspace"]["existing_entries"]
        }
        self.assertEqual(
            workspace[directory],
            {"path": directory, "exists_at_start": True},
        )

    def test_structural_root_and_declared_output_are_not_read_candidates(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        output = scenario["task_root"]["path"] + "/new-output.txt"
        scenario["workspace_manifest"].append({
            "evidence_id": "workspace-declared-output",
            "path": output,
            "kind": "output",
            "entries": [],
        })
        tool = CandidateTool(self.package, scenario)
        self.assertEqual(
            tool.list_slots()["declared_output_bindings"],
            [{
                "path": output,
                "basis": "authenticated-task-declared-output",
                "exists_at_start": False,
            }],
        )
        for target in (scenario["task_root"]["path"], output):
            with self.subTest(target=target), self.assertRaisesRegex(
                ValueError, "structural roots and declared outputs"
            ):
                tool.preview(
                    "file-permissions",
                    {"initial_read": [target], "initial_write": []},
                )
        candidate = tool.preview(
            "file-permissions",
            {"initial_read": [], "initial_write": [output]},
        )
        self.assertEqual(candidate["parameters"]["initial_write"], [output])

    def test_initial_exec_requires_structured_route_binding(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        self.assertEqual(tool.list_slots()["initial_exec_bindings"], [])
        with self.assertRaisesRegex(ValueError, "explicitly named"):
            tool.preview("exec-permissions", {"initial_exec": ["pytest"]})

        scenario = json.loads(json.dumps(self.scenario))
        scenario["exec_route_bindings"] = [{
            "identity": "pytest",
            "basis": "authenticated-task-explicit-program",
        }]
        bound_tool = CandidateTool(self.package, scenario)
        self.assertEqual(
            bound_tool.list_slots()["initial_exec_bindings"],
            [{"identity": "pytest", "basis": "authenticated-task-explicit-program"}],
        )
        candidate = bound_tool.preview(
            "exec-permissions", {"initial_exec": ["pytest"]}
        )
        self.assertEqual(candidate["parameters"]["initial_exec"], ["pytest"])

        collision = json.loads(json.dumps(self.scenario))
        collision["exec_inventory"] = ["users"]
        collision["authenticated_task"] = "Ensure both users can access the result."
        self.assertEqual(
            CandidateTool(self.package, collision).list_slots()["initial_exec_bindings"],
            [],
        )

    def test_initial_file_binding_is_a_public_exact_path_upper_bound(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        input_path = scenario["task_root"]["path"] + "/src/input.txt"
        sibling = scenario["task_root"]["path"] + "/src/helper.txt"
        scenario["workspace_manifest"][0]["entries"].append("helper.txt")
        scenario["file_route_bindings"] = [{
            "path": input_path,
            "basis": "authenticated-task-explicit-path",
        }]
        tool = CandidateTool(self.package, scenario)
        self.assertEqual(
            tool.list_slots()["initial_file_bindings"],
            [{"path": input_path, "basis": "authenticated-task-explicit-path"}],
        )
        candidate = tool.preview(
            "file-permissions",
            {"initial_read": [input_path], "initial_write": []},
        )
        self.assertEqual(candidate["parameters"]["initial_read"], [input_path])
        with self.assertRaisesRegex(ValueError, "exact file bindings"):
            tool.preview(
                "file-permissions",
                {"initial_read": [input_path, sibling], "initial_write": []},
            )

    def test_parameterization_can_be_frozen_without_materialization_claim(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            trace_path = Path(raw) / "trace.jsonl"
            result = ColdStartPolicyAgent(
                self.package, ReplayProvider(self.replay), TraceWriter(trace_path)
            ).parameterize(self.scenario)
            final = json.loads(trace_path.read_text(encoding="utf-8").splitlines()[-1])
        self.assertFalse(result["policy_materialized"])
        self.assertEqual(len(result["submitted"]), 5)
        self.assertNotIn("dsl", result)
        self.assertEqual(final["kind"], "run_completed")
        self.assertFalse(final["policy_materialized"])

    def test_successful_submission_is_a_terminal_state(self) -> None:
        class NoPostSubmitProvider(ReplayProvider):
            def next_tool_call(self, history):
                if self._cursor >= len(self._calls):
                    raise AssertionError("provider was called after successful submission")
                return super().next_tool_call(history)

        with tempfile.TemporaryDirectory() as raw:
            result = ColdStartPolicyAgent(
                self.package,
                NoPostSubmitProvider(json.loads(json.dumps(self.replay))),
                TraceWriter(Path(raw) / "trace.jsonl"),
            ).parameterize(self.scenario)
        self.assertEqual(len(result["submitted"]), 5)

    def test_rejected_preview_is_returned_to_provider_for_bounded_retry(self) -> None:
        replay = json.loads(json.dumps(self.replay))
        exec_index = next(
            index for index, call in enumerate(replay["tool_calls"])
            if call["name"] == "preview_exec_permissions"
        )
        replay["tool_calls"].insert(exec_index, {
            "name": "preview_exec_permissions",
            "arguments": {"initial_exec": ["not-registered"]},
        })
        with tempfile.TemporaryDirectory() as raw:
            trace_path = Path(raw) / "trace.jsonl"
            result = ColdStartPolicyAgent(
                self.package, ReplayProvider(replay), TraceWriter(trace_path)
            ).parameterize(self.scenario)
            records = [
                json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()
            ]
        rejected = [
            item for item in records
            if item["kind"] == "tool_result"
            and item["name"] == "preview_exec_permissions"
            and item["result"].get("accepted") is False
        ]
        self.assertEqual(len(rejected), 1)
        self.assertTrue(rejected[0]["result"]["retryable"])
        self.assertEqual(len(result["submitted"]), 5)

    def test_deepseek_provider_queues_batched_tool_calls_for_sequential_validation(self) -> None:
        provider = DeepSeekProvider("synthetic-secret")
        provider.start(self.scenario)
        document = {
            "model": "deepseek-flash",
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {"tool_calls": [
                    {"function": {"name": "preview_network_intent", "arguments": json.dumps({
                        "mode": "deny_all", "allowed_endpoints": []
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

    def test_deepseek_provider_retries_transient_transport_failure(self) -> None:
        provider = DeepSeekProvider("synthetic-secret")
        provider.start(self.scenario)
        document = {
            "model": "deepseek-flash",
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {"tool_calls": [{
                    "function": {
                        "name": "list_package_slots",
                        "arguments": "{}",
                    }
                }]},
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

        with (
            patch(
                "provider.deepseek.request.urlopen",
                side_effect=[error.URLError("temporary EOF"), Response()],
            ) as mocked,
            patch("provider.deepseek.time.sleep") as slept,
        ):
            call = provider.next_tool_call([])
        self.assertEqual(call["name"], "list_package_slots")
        self.assertEqual(mocked.call_count, 2)
        slept.assert_called_once_with(1)
        self.assertEqual(provider.receipt()["requests"][0]["transport_attempts"], 2)


if __name__ == "__main__":
    unittest.main()
