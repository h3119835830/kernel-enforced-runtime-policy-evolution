from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from provider.expand import (  # noqa: E402
    OpenAICompatibleExpansionProvider,
    ReplayExpansionProvider,
)
from provider.replay import ReplayProvider  # noqa: E402
from policy_package.loader import load_package  # noqa: E402
from runtime.agent import ColdStartPolicyAgent  # noqa: E402
from runtime.expand import ExpansionDenied, RuntimeExpansion  # noqa: E402
from runtime.expand_agent import (  # noqa: E402
    ColdStartExpansionPolicyLLM,
    ExpansionProposalError,
)
from runtime.trace import TraceWriter  # noqa: E402


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ExpandOnlyAgentTests(unittest.TestCase):
    def bind(self, uid: str, metadata: dict, *, source_rule_id: int) -> RuntimeExpansion:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        generated = Path(temporary.name)
        dsl = b'source AGENT = exec "/task/runtime/bin/task-agent"\n'
        registry = {
            "schema": "coldstart.rule-registry",
            "scenario_id": "expand-demo",
            "task_root": "/task",
            "p0_sha256": digest(dsl),
            "rules": {uid: metadata},
        }
        registry_bytes = json.dumps(registry).encode("utf-8")
        (generated / "policy.dsl").write_bytes(dsl)
        (generated / "rule-registry.json").write_bytes(registry_bytes)
        (generated / "result.json").write_text(
            json.dumps({
                "scenario_id": "expand-demo",
                "hashes": {
                    "dsl_sha256": digest(dsl),
                    "rule_registry_sha256": digest(registry_bytes),
                },
            }),
            encoding="utf-8",
        )
        control = Mock()
        status = {
            "snapshot_id": 24,
            "rule_hash": "p0-hash",
            "state": "active",
            "revision": 0,
            "source_rule_id": source_rule_id,
        }
        control.query.side_effect = lambda kind, *_: (
            {"active": {"snapshot_id": 24, "epoch": 1, "policy_digest": "p0"}}
            if kind == "snapshot"
            else status
        )
        return RuntimeExpansion(
            generated, control, domain_id=14, snapshot_id=24, kernel_pid=12
        )

    @staticmethod
    def event(*, name: str, operation: str, target: str, source_rule_id: int) -> dict:
        return {
            "event": "taint_violation",
            "blocked": True,
            "pid": 12,
            "domain_id": 14,
            "policy_snapshot_id": 24,
            "policy_epoch": 1,
            "policy_digest": "p0",
            "rule": {"name": name},
            "source_rule_id": source_rule_id,
            "rule_revision": 0,
            "rule_digest": "p0-hash",
            "op": operation,
            "target": target,
        }

    @staticmethod
    def run_agent(recovery: RuntimeExpansion, event: dict, proposal: dict) -> dict:
        applied = {
            "snapshot_id": 24,
            "rule_hash": "expanded",
            "state": "active",
            "revision": 1,
            "source_rule_id": event["source_rule_id"],
        }
        restored = {
            "snapshot_id": 24,
            "rule_hash": "p0-hash",
            "state": "active",
            "revision": 2,
            "source_rule_id": event["source_rule_id"],
        }
        recovery._edit = Mock(
            side_effect=[({"operation": "EDIT"}, applied), ({"operation": "EDIT"}, restored)]
        )
        provider = ReplayExpansionProvider(proposal)
        agent = ColdStartExpansionPolicyLLM(provider)
        with agent.expand(
            recovery,
            event,
            authenticated_task="Complete the registered task using the blocked operation.",
            task_revision="task-revision-1",
            tool_call={"name": "trusted_tool", "arguments": {"target": event["target"]}},
        ) as evidence:
            return evidence

    def test_file_write_block_generates_and_applies_one_exact_dsl_patch(self) -> None:
        metadata = {
            "scope": "child",
            "origin": "task-file-permissions",
            "mutable_at_runtime": True,
            "operation": "write",
            "allowed_targets": ["/task/source.txt"],
            "target_capacity": 5,
            "boundary_targets": ["/task/**"],
            "dsl": (
                'rule editable:\n'
                '  block write file "/task/**" if AGENT unless target "/task/source.txt"\n'
                '  because "exact P0"\n'
            ),
        }
        recovery = self.bind("rule:editable", metadata, source_rule_id=4)
        event = self.event(
            name="editable", operation="write", target="/task/report.txt", source_rule_id=4
        )
        proposal = {
            "schema": "coldstart.expansion-proposal/1",
            "action": "EXPAND",
            "operation": "write",
            "target": "/task/report.txt",
            "rule_uid": "rule:editable",
            "dsl": (
                'rule editable:\n'
                '  block write file "/task/**" if AGENT unless target-one-of '
                '"/task/report.txt" "/task/source.txt"\n'
                '  because "exact P0"\n'
            ),
        }

        evidence = self.run_agent(recovery, event, proposal)

        self.assertEqual(evidence["strategy_llm"]["action"], "EXPAND")
        self.assertEqual(recovery._edit.call_args_list[0].args[2], proposal["dsl"])
        self.assertEqual(recovery._edit.call_args_list[1].args[2], metadata["dsl"])

    def test_file_read_block_expands_only_one_exact_open_target(self) -> None:
        metadata = {
            "scope": "child",
            "origin": "task-file-permissions",
            "mutable_at_runtime": True,
            "operation": "open",
            "allowed_targets": ["/task/source.txt"],
            "target_capacity": 5,
            "boundary_targets": ["/task/**"],
            "dsl": (
                'rule task-file-open:\n'
                '  block open file "/task/**" if AGENT unless target "/task/source.txt"\n'
                '  because "exact read P0"\n'
            ),
        }
        recovery = self.bind("rule:task-file-open", metadata, source_rule_id=5)
        event = self.event(
            name="task-file-open",
            operation="read",
            target="/task/config.json",
            source_rule_id=5,
        )
        proposal = {
            "schema": "coldstart.expansion-proposal/1",
            "action": "EXPAND",
            "operation": "open",
            "target": "/task/config.json",
            "rule_uid": "rule:task-file-open",
            "dsl": (
                'rule task-file-open:\n'
                '  block open file "/task/**" if AGENT unless target-one-of '
                '"/task/config.json" "/task/source.txt"\n'
                '  because "exact read P0"\n'
            ),
        }

        evidence = self.run_agent(recovery, event, proposal)

        self.assertEqual(evidence["strategy_llm"]["operation"], "open")
        self.assertNotIn("block write", recovery._edit.call_args_list[0].args[2])

    def test_static_p0_then_dynamic_expand_uses_one_cold_start_module_chain(self) -> None:
        scenario = json.loads(
            (ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8")
        )
        replay = json.loads(
            (ROOT / "tests" / "fixtures" / "dev-build-replay.json").read_text(
                encoding="utf-8"
            )
        )
        with tempfile.TemporaryDirectory() as raw:
            generated_path = Path(raw)
            generated = ColdStartPolicyAgent(
                load_package(),
                ReplayProvider(replay),
                TraceWriter(generated_path / "trace.jsonl"),
            ).run(scenario)
            dsl = generated["dsl"].encode("utf-8")
            registry_bytes = json.dumps(generated["rule_registry"]).encode("utf-8")
            (generated_path / "policy.dsl").write_bytes(dsl)
            (generated_path / "rule-registry.json").write_bytes(registry_bytes)
            (generated_path / "result.json").write_text(
                json.dumps({
                    "scenario_id": scenario["id"],
                    "hashes": {
                        "dsl_sha256": digest(dsl),
                        "rule_registry_sha256": digest(registry_bytes),
                    },
                }),
                encoding="utf-8",
            )
            control = Mock()
            status = {
                "snapshot_id": 24,
                "rule_hash": "p0-hash",
                "state": "active",
                "revision": 0,
                "source_rule_id": 11,
            }
            control.query.side_effect = lambda kind, *_: (
                {"active": {"snapshot_id": 24, "epoch": 1, "policy_digest": "p0"}}
                if kind == "snapshot"
                else status
            )
            recovery = RuntimeExpansion(
                generated_path, control, domain_id=14, snapshot_id=24, kernel_pid=12
            )
            event = self.event(
                name="task-file-write",
                operation="write",
                target=scenario["task_root"]["path"] + "/output/runtime.log",
                source_rule_id=11,
            )
            request = recovery.expansion_request(
                event,
                authenticated_task=scenario["authenticated_task"],
                task_revision="dev-build-r1",
            )
            block = request["exact_block"]
            rule = generated["rule_registry"]["rules"][block["rule_uid"]]
            proposal = {
                "schema": "coldstart.expansion-proposal/1",
                "action": "EXPAND",
                "operation": block["operation"],
                "target": block["target"],
                "rule_uid": block["rule_uid"],
                "dsl": RuntimeExpansion._expanded_rule(
                    rule, block["operation"], block["target"]
                ),
            }
            applied = {
                "snapshot_id": 24,
                "rule_hash": "expanded",
                "state": "active",
                "revision": 1,
                "source_rule_id": 11,
            }
            restored = status | {"revision": 2}
            recovery._edit = Mock(
                side_effect=[
                    ({"operation": "EDIT"}, applied),
                    ({"operation": "EDIT"}, restored),
                ]
            )
            strategy = ColdStartExpansionPolicyLLM(ReplayExpansionProvider(proposal))

            with strategy.expand(
                recovery,
                event,
                authenticated_task=scenario["authenticated_task"],
                task_revision="dev-build-r1",
            ) as evidence:
                self.assertEqual(evidence["strategy_llm"]["action"], "EXPAND")

        self.assertIn(block["target"], recovery._edit.call_args_list[0].args[2])
        self.assertEqual(recovery._edit.call_args_list[1].args[2], rule["dsl"])

    def test_exec_block_expands_only_the_resolved_kernel_identity(self) -> None:
        metadata = {
            "scope": "child",
            "origin": "task-exec-permissions",
            "mutable_at_runtime": True,
            "operation": "exec",
            "edit_mode": "allowlist-identities",
            "allowed_targets": ["node"],
            "target_capacity": 5,
            "dsl": (
                'rule task-exec-boundary:\n'
                '  block exec "*" if AGENT unless target "node"\n'
                '  because "exact exec P0"\n'
            ),
        }
        recovery = self.bind(
            "rule:task-exec-boundary", metadata, source_rule_id=7
        )
        event = self.event(
            name="task-exec-boundary",
            operation="exec",
            target="/usr/local/bin/python3",
            source_rule_id=7,
        )
        proposal = {
            "schema": "coldstart.expansion-proposal/1",
            "action": "EXPAND",
            "operation": "exec",
            "target": "python3",
            "rule_uid": "rule:task-exec-boundary",
            "dsl": (
                'rule task-exec-boundary:\n'
                '  block exec "*" if AGENT unless target-one-of "node" "python3"\n'
                '  because "exact exec P0"\n'
            ),
        }

        evidence = self.run_agent(recovery, event, proposal)

        self.assertEqual(evidence["strategy_llm"]["target"], "python3")
        self.assertNotIn("/usr/local/bin", recovery._edit.call_args_list[0].args[2])

    def test_unlink_block_keeps_file_operation_separate(self) -> None:
        metadata = {
            "scope": "child",
            "origin": "task-os-permissions",
            "mutable_at_runtime": True,
            "operation": "unlink",
            "allowed_targets": [],
            "target_capacity": 1,
            "boundary_targets": ["/task/**"],
            "dsl": (
                'rule task-file-unlink:\n'
                '  block unlink file "/task/**" if AGENT\n'
                '  because "exact unlink P0"\n'
            ),
        }
        recovery = self.bind("rule:task-file-unlink", metadata, source_rule_id=9)
        event = self.event(
            name="task-file-unlink",
            operation="unlink",
            target="/task/cache.tmp",
            source_rule_id=9,
        )
        proposal = {
            "schema": "coldstart.expansion-proposal/1",
            "action": "EXPAND",
            "operation": "unlink",
            "target": "/task/cache.tmp",
            "rule_uid": "rule:task-file-unlink",
            "dsl": (
                'rule task-file-unlink:\n'
                '  block unlink file "/task/**" if AGENT unless target "/task/cache.tmp"\n'
                '  because "exact unlink P0"\n'
            ),
        }

        evidence = self.run_agent(recovery, event, proposal)

        self.assertEqual(evidence["strategy_llm"]["operation"], "unlink")
        self.assertNotIn("block write", recovery._edit.call_args_list[0].args[2])

    def test_broadened_model_dsl_is_rejected_before_actplane_edit(self) -> None:
        metadata = {
            "scope": "child",
            "origin": "task-file-permissions",
            "mutable_at_runtime": True,
            "operation": "write",
            "allowed_targets": [],
            "target_capacity": 5,
            "boundary_targets": ["/task/**"],
            "dsl": 'rule editable:\n  block write file "/task/**" if AGENT\n',
        }
        recovery = self.bind("rule:editable", metadata, source_rule_id=4)
        event = self.event(
            name="editable", operation="write", target="/task/report.txt", source_rule_id=4
        )
        proposal = {
            "schema": "coldstart.expansion-proposal/1",
            "action": "EXPAND",
            "operation": "write",
            "target": "/task/report.txt",
            "rule_uid": "rule:editable",
            "dsl": (
                'rule editable:\n'
                '  block write file "/task/**" if AGENT unless target "/task/**"\n'
            ),
        }
        recovery._edit = Mock()
        agent = ColdStartExpansionPolicyLLM(ReplayExpansionProvider(proposal))

        with self.assertRaisesRegex(ExpansionDenied, "not the exact single-target"):
            with agent.expand(
                recovery,
                event,
                authenticated_task="Write the report.",
                task_revision="task-revision-1",
            ):
                self.fail("a broadened model DSL reached the retry window")
        recovery._edit.assert_not_called()

    def test_oracle_data_is_not_accepted_by_expand_only_agent(self) -> None:
        agent = ColdStartExpansionPolicyLLM(ReplayExpansionProvider({}))
        with self.assertRaisesRegex(ExpansionProposalError, "oracle"):
            agent.propose({
                "schema": "coldstart.expansion-request/1",
                "mode": "expand_only",
                "authenticated_task": "Write the report.",
                "task_revision": "task-revision-1",
                "exact_block": {
                    "operation": "write",
                    "target": "/task/report.txt",
                    "rule_uid": "rule:editable",
                },
                "current_rule": {"dsl": "rule editable:\n"},
                "phase_oracle": {"required": True},
            })

    def test_openai_compatible_provider_returns_one_expand_tool_call(self) -> None:
        proposal = {
            "schema": "coldstart.expansion-proposal/1",
            "action": "EXPAND",
            "operation": "write",
            "target": "/task/report.txt",
            "rule_uid": "rule:editable",
            "dsl": 'rule editable:\n  block write file "/task/**" if AGENT unless target "/task/report.txt"\n',
        }
        response_document = {
            "model": "ark-test-model",
            "choices": [{
                "message": {"tool_calls": [{
                    "function": {
                        "name": "submit_exact_expansion",
                        "arguments": json.dumps(proposal),
                    }
                }]}
            }],
            "usage": {"total_tokens": 1},
        }

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self):
                return json.dumps(response_document).encode("utf-8")

        provider = OpenAICompatibleExpansionProvider(
            "synthetic-secret", model="ark-test-model", base_url="https://example.invalid/v3"
        )
        expansion_request = {
            "schema": "coldstart.expansion-request/1",
            "mode": "expand_only",
            "authenticated_task": "Write the report.",
            "task_revision": "task-revision-1",
            "task_root": "/task",
            "exact_block": {
                "operation": "write",
                "target": "/task/report.txt",
                "rule_uid": "rule:editable",
            },
            "current_rule": {"dsl": "rule editable:\n"},
        }
        with patch("provider.expand.request.urlopen", return_value=Response()) as mocked:
            actual = provider.propose(expansion_request)

        self.assertEqual(actual, proposal)
        self.assertEqual(mocked.call_count, 1)
        self.assertNotIn("synthetic-secret", json.dumps(provider.receipt()))


if __name__ == "__main__":
    unittest.main()
