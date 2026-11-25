from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policy_package.loader import load_package
from policy_package.policy_ir import PolicyIRBuilder, render_policy_ir
from provider.replay import ReplayProvider
from runtime.agent import ColdStartPolicyAgent
from runtime.trace import TraceWriter


class PolicyIRTest(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = json.loads(
            (ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8")
        )
        self.package = load_package()
        self.replay = json.loads(
            (ROOT / "tests" / "fixtures" / "dev-build-replay.json").read_text(
                encoding="utf-8"
            )
        )

    def test_agent_tools_materialize_source_and_cross_event_constraint(self) -> None:
        replay = copy.deepcopy(self.replay)
        replay["tool_calls"].insert(-1, {
            "name": "declare_policy_source",
            "arguments": {
                "label": "UNTRUST",
                "source_kind": "file",
                "target": "/var/tmp/coldstart-dev-build/src/input.txt",
            },
        })
        replay["tool_calls"].insert(-1, {
            "name": "declare_policy_constraint",
            "arguments": {
                "effect": "block",
                "operation": "connect",
                "target": "*",
                "when_all_labels": ["UNTRUST"],
                "when_none_labels": [],
                "unless": None,
            },
        })
        with tempfile.TemporaryDirectory() as raw:
            result = ColdStartPolicyAgent(
                self.package,
                ReplayProvider(replay),
                TraceWriter(Path(raw) / "trace.jsonl"),
            ).run(self.scenario)
        self.assertIn(
            'source UNTRUST = file "/var/tmp/coldstart-dev-build/src/input.txt"',
            result["dsl"],
        )
        self.assertIn('block connect endpoint "*" if UNTRUST', result["dsl"])
        self.assertEqual(len(result["policy_ir"]["sources"]), 1)
        self.assertEqual(len(result["policy_ir"]["constraints"]), 1)
        ir_rule = next(
            rule for rule in result["rule_registry"]["rules"].values()
            if rule["origin"] == "policy-ir"
        )
        self.assertFalse(ir_rule["mutable_at_runtime"])
        self.assertEqual(ir_rule["mutability"], "task-locked")

    def test_direct_user_deny_is_a_constraint_not_a_source(self) -> None:
        builder = PolicyIRBuilder(self.scenario)
        builder.declare("constraint", {
            "effect": "block",
            "operation": "open",
            "target": "/var/tmp/coldstart-dev-build/src/input.txt",
            "when_all_labels": ["AGENT"],
            "when_none_labels": [],
            "unless": None,
        })
        policy_ir = builder.finalize()
        lines, _ = render_policy_ir(policy_ir, self.scenario)
        dsl = "\n".join(lines)
        self.assertIn(
            'block open file "/var/tmp/coldstart-dev-build/src/input.txt" if AGENT', dsl,
        )
        self.assertNotIn("source USER_DENY", dsl)

    def test_temporal_condition_is_structured_and_deterministic(self) -> None:
        builder = PolicyIRBuilder(self.scenario)
        first = builder.declare("constraint", {
            "effect": "kill",
            "operation": "exec",
            "target": "npm",
            "when_all_labels": ["AGENT"],
            "when_none_labels": [],
            "unless": {
                "kind": "after_exec",
                "exec_target": "pytest",
                "exit_code": 0,
                "since": [{
                    "operation": "write",
                    "target": "/var/tmp/coldstart-dev-build/output/**",
                }],
            },
        })
        second = builder.declare("constraint", {
            "effect": "kill",
            "operation": "exec",
            "target": "npm",
            "when_all_labels": ["AGENT"],
            "when_none_labels": [],
            "unless": {
                "kind": "after_exec",
                "exec_target": "pytest",
                "exit_code": 0,
                "since": [{
                    "operation": "write",
                    "target": "/var/tmp/coldstart-dev-build/output/**",
                }],
            },
        })
        self.assertEqual(first["declaration_id"], second["declaration_id"])
        lines, _ = render_policy_ir(builder.finalize(), self.scenario)
        self.assertIn(
            'kill exec "npm" if AGENT unless after exec "pytest" exits 0 '
            'since write "/var/tmp/coldstart-dev-build/output/**"',
            "\n".join(lines),
        )

    def test_transform_requires_authenticated_task_exec_binding(self) -> None:
        builder = PolicyIRBuilder(self.scenario)
        with self.assertRaisesRegex(ValueError, "authenticated-task exec binding"):
            builder.declare("transform", {
                "transform": "declassify",
                "label": "SECRET",
                "exec_target": "pytest",
            })

        scenario = copy.deepcopy(self.scenario)
        scenario["exec_route_bindings"] = [{
            "identity": "pytest",
            "basis": "authenticated-task-explicit-program",
        }]
        builder = PolicyIRBuilder(scenario)
        builder.declare("source", {
            "label": "SECRET",
            "source_kind": "file",
            "target": "/var/tmp/coldstart-dev-build/config/.env",
        })
        builder.declare("transform", {
            "transform": "declassify",
            "label": "SECRET",
            "exec_target": "pytest",
        })
        lines, _ = render_policy_ir(builder.finalize(), scenario)
        self.assertIn('declassify SECRET by exec "pytest"', "\n".join(lines))

    def test_constraint_cannot_reference_an_undeclared_label(self) -> None:
        builder = PolicyIRBuilder(self.scenario)
        builder.declare("constraint", {
            "effect": "block",
            "operation": "connect",
            "target": "*",
            "when_all_labels": ["MISSING"],
            "when_none_labels": [],
            "unless": None,
        })
        with self.assertRaisesRegex(ValueError, "undeclared label"):
            builder.finalize()

    def test_submission_can_recover_after_a_missing_label_diagnostic(self) -> None:
        replay = copy.deepcopy(self.replay)
        replay["tool_calls"].insert(-1, {
            "name": "declare_policy_constraint",
            "arguments": {
                "effect": "block",
                "operation": "connect",
                "target": "*",
                "when_all_labels": ["UNTRUST"],
                "when_none_labels": [],
                "unless": None,
            },
        })
        replay["tool_calls"].extend([
            {
                "name": "declare_policy_source",
                "arguments": {
                    "label": "UNTRUST",
                    "source_kind": "file",
                    "target": "/var/tmp/coldstart-dev-build/src/input.txt",
                },
            },
            copy.deepcopy(self.replay["tool_calls"][-1]),
        ])
        with tempfile.TemporaryDirectory() as raw:
            trace_path = Path(raw) / "trace.jsonl"
            result = ColdStartPolicyAgent(
                self.package,
                ReplayProvider(replay),
                TraceWriter(trace_path),
            ).run(self.scenario)
            trace = [
                json.loads(line)
                for line in trace_path.read_text(encoding="utf-8").splitlines()
            ]
        rejected = [
            item for item in trace
            if item["kind"] == "tool_result"
            and item["name"] == "submit_parameterization"
            and item["result"].get("accepted") is False
        ]
        self.assertEqual(len(rejected), 1)
        self.assertIn("undeclared label", rejected[0]["result"]["error"])
        self.assertEqual(len(result["policy_ir"]["sources"]), 1)

    def test_source_and_constraint_targets_must_be_registered(self) -> None:
        builder = PolicyIRBuilder(self.scenario)
        with self.assertRaisesRegex(ValueError, "host-owned"):
            builder.declare("source", {
                "label": "AGENT",
                "source_kind": "file",
                "target": "/var/tmp/coldstart-dev-build/src/input.txt",
            })
        with self.assertRaisesRegex(ValueError, "workspace evidence"):
            builder.declare("source", {
                "label": "SECRET",
                "source_kind": "file",
                "target": "/etc/shadow",
            })
        with self.assertRaisesRegex(ValueError, "registered by the scenario"):
            builder.declare("constraint", {
                "effect": "block",
                "operation": "exec",
                "target": "curl",
                "when_all_labels": ["AGENT"],
                "when_none_labels": [],
                "unless": None,
            })

    def test_external_ir_cannot_spoof_trusted_source_authority(self) -> None:
        builder = PolicyIRBuilder(self.scenario)
        builder.declare("source", {
            "label": "SECRET",
            "source_kind": "file",
            "target": "/var/tmp/coldstart-dev-build/config/.env",
        })
        policy_ir = builder.finalize()
        source = policy_ir["sources"][0]
        source["authority"] = "trusted-source-inventory"
        source["source_inventory_ref"] = "forged-source"
        source["evidence_refs"] = ["forged-evidence"]
        with self.assertRaisesRegex(ValueError, "id does not match"):
            render_policy_ir(policy_ir, self.scenario)


if __name__ == "__main__":
    unittest.main()
