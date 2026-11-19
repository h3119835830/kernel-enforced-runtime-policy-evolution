from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from runtime.expand import ExpansionDenied, RuntimeExpansion


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ExpansionTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.generated = Path(temporary.name)
        self.dsl = b'source AGENT = exec "/task/runtime/bin/task-agent"\n'
        self.registry = {
            "schema": "coldstart.rule-registry", "scenario_id": "demo", "task_root": "/task",
            "p0_sha256": digest(self.dsl), "rules": {
                "rule:editable": {
                    "scope": "child", "origin": "task-file-permissions", "mutable_at_runtime": True,
                    "operation": "write", "allowed_targets": ["/task/source.txt"],
                    "dsl": 'rule editable:\n  block write file "/task/**" if AGENT unless target "/task/source.txt"\n  because "exact P0"\n',
                },
                "rule:root": {"scope": "child", "origin": "task-root", "mutable_at_runtime": False},
            },
        }
        registry_bytes = json.dumps(self.registry).encode()
        (self.generated / "policy.dsl").write_bytes(self.dsl)
        (self.generated / "rule-registry.json").write_bytes(registry_bytes)
        (self.generated / "result.json").write_text(json.dumps({"scenario_id": "demo", "hashes": {
            "dsl_sha256": digest(self.dsl), "rule_registry_sha256": digest(registry_bytes),
        }}), encoding="utf-8")
        self.control = Mock()
        status = {"rule_hash": "p0-hash", "state": "active", "revision": 0, "source_rule_id": 4}
        self.control.query.side_effect = lambda kind, *_: (
            {"active": {"snapshot_id": 24, "epoch": 1, "policy_digest": "p0"}} if kind == "snapshot" else status
        )
        self.event = {
            "event": "taint_violation", "blocked": True, "pid": 12, "domain_id": 14,
            "policy_snapshot_id": 24, "policy_epoch": 1, "policy_digest": "p0",
            "rule": {"name": "editable"}, "source_rule_id": 4, "rule_revision": 0,
            "rule_digest": "p0-hash", "op": "write", "target": "/task/report.txt",
        }

    def bind(self) -> RuntimeExpansion:
        return RuntimeExpansion(self.generated, self.control, domain_id=14, snapshot_id=24, kernel_pid=12)

    def test_registry_edits_are_rejected_before_contacting_kernel(self) -> None:
        self.registry["rules"]["rule:root"]["mutable_at_runtime"] = True
        (self.generated / "rule-registry.json").write_text(json.dumps(self.registry), encoding="utf-8")
        with self.assertRaisesRegex(ExpansionDenied, "do not match"):
            self.bind()
        self.control.query.assert_not_called()

    def test_unbound_stale_and_nonliteral_blocks_cannot_edit(self) -> None:
        recovery = self.bind()
        for fields, expected in [
            ({"pid": 99}, "does not belong"),
            ({"rule_revision": 1}, "stale or incomplete"),
            ({"target": "/task/../other.txt"}, "literal path"),
            ({"target": "/task/reports/**"}, "literal path"),
            ({"target": "/task-sibling/report.txt"}, "literal path"),
            ({"rule": {"name": "root"}}, "protected"),
        ]:
            with self.subTest(fields=fields), self.assertRaisesRegex(ExpansionDenied, expected):
                event = self.event | fields
                with recovery.expand(event, approved_operation="write", approved_target=event["target"]):
                    self.fail("invalid block acquired a rule edit")
        self.assertTrue(all(call.args[1] == "query" for call in self.control.query.call_args_list))

    def test_exact_expansion_uses_target_one_of_and_restores_p0(self) -> None:
        recovery = self.bind()
        applied = {"rule_hash": "expanded", "state": "active", "revision": 1, "source_rule_id": 4}
        restored = {"rule_hash": "p0-hash", "state": "active", "revision": 2, "source_rule_id": 4}
        recovery._edit = Mock(side_effect=[({"operation": "EDIT"}, applied), ({"operation": "EDIT"}, restored)])

        with recovery.expand(
            self.event, approved_operation="write", approved_target="/task/report.txt",
        ) as evidence:
            self.assertEqual(evidence["readback"], applied)

        first_fragment = recovery._edit.call_args_list[0].args[2]
        self.assertIn(
            'unless target-one-of "/task/report.txt" "/task/source.txt"',
            first_fragment,
        )
        self.assertEqual(recovery._edit.call_args_list[1].args[2], self.registry["rules"]["rule:editable"]["dsl"])
