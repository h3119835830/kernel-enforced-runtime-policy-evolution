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
                    "target_capacity": 5,
                    "boundary_targets": ["/task/**"],
                    "dsl": 'rule editable:\n  block write file "/task/**" if AGENT unless target "/task/source.txt"\n  because "exact P0"\n',
                },
                "rule:root": {"scope": "child", "origin": "task-root", "mutable_at_runtime": False},
                "rule:exec": {
                    "scope": "child", "origin": "task-exec-permissions", "mutable_at_runtime": True,
                    "operation": "exec", "allowed_targets": ["/task/runtime/bin/task-agent"],
                    "target_capacity": 5,
                    "dsl": 'rule exec:\n  block exec "*" if AGENT unless target "/task/runtime/bin/task-agent"\n  because "exact exec P0"\n',
                },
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

    def test_imported_policy_requires_pinned_compiled_receipt_and_original_registry(self) -> None:
        receipt = {"compiled": True, "case_id": "demo", "artifact_sha256": {
            name: digest((self.generated / name).read_bytes()) for name in ("policy.dsl", "rule-registry.json")
        }}
        data = json.dumps(receipt).encode()
        (self.generated / "receipt.json").write_bytes(data)
        def bind(pin):
            return RuntimeExpansion(self.generated, self.control, domain_id=23, snapshot_id=24,
                                    kernel_pid=12, import_receipt_sha256=pin)
        self.assertEqual(bind(digest(data)).task_root.as_posix(), "/task")
        with self.assertRaisesRegex(ExpansionDenied, "trusted handoff"):
            bind("incorrect")
        (self.generated / "rule-registry.json").write_text(json.dumps(self.registry, indent=2))
        with self.assertRaisesRegex(ExpansionDenied, "do not match"):
            bind(digest(data))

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

    def test_relative_descendant_event_binds_to_session_root_and_task_root(self) -> None:
        recovery = self.bind()
        event = self.event | {
            "pid": 99, "ppid": 55, "session_root": 12, "target": "reports/result.txt",
        }
        applied = {"rule_hash": "expanded", "state": "active", "revision": 1, "source_rule_id": 4}
        restored = {"rule_hash": "p0-hash", "state": "active", "revision": 2, "source_rule_id": 4}
        recovery._edit = Mock(side_effect=[({"operation": "EDIT"}, applied), ({"operation": "EDIT"}, restored)])

        with recovery.expand(
            event, approved_operation="write", approved_target="/task/reports/result.txt",
        ):
            pass
        self.assertIn(
            '"/task/reports/result.txt"', recovery._edit.call_args_list[0].args[2]
        )

        event.pop("session_root")
        with self.assertRaisesRegex(ExpansionDenied, "does not belong"):
            with recovery.expand(
                event, approved_operation="write", approved_target="/task/reports/result.txt",
            ):
                self.fail("an unbound descendant acquired a rule edit")

    def test_file_expansion_updates_every_registered_boundary_clause(self) -> None:
        self.registry["rules"]["rule:editable"].update({
            "boundary_targets": ["/task/**", "/tmp/result.txt"],
            "dsl": (
                'rule editable:\n'
                '  block write file "/task/**" if AGENT unless target "/task/source.txt"\n'
                '  block write file "/tmp/result.txt" if AGENT unless target "/task/source.txt"\n'
                '  because "exact P0"\n'
            ),
        })
        registry_bytes = json.dumps(self.registry).encode()
        (self.generated / "rule-registry.json").write_bytes(registry_bytes)
        result = json.loads((self.generated / "result.json").read_text(encoding="utf-8"))
        result["hashes"]["rule_registry_sha256"] = digest(registry_bytes)
        (self.generated / "result.json").write_text(json.dumps(result), encoding="utf-8")
        recovery = self.bind()
        event = self.event | {"target": "/tmp/result.txt"}
        applied = {"rule_hash": "expanded", "state": "active", "revision": 1, "source_rule_id": 4}
        restored = {"rule_hash": "p0-hash", "state": "active", "revision": 2, "source_rule_id": 4}
        recovery._edit = Mock(side_effect=[({"operation": "EDIT"}, applied), ({"operation": "EDIT"}, restored)])

        with recovery.expand(
            event, approved_operation="write", approved_target="/tmp/result.txt",
        ):
            pass
        fragment = recovery._edit.call_args_list[0].args[2]
        self.assertEqual(fragment.count('unless target-one-of "/task/source.txt" "/tmp/result.txt"'), 2)

    def test_file_expansion_rejects_a_sixth_exact_target(self) -> None:
        targets = [f"/task/file-{index:02d}" for index in range(5)]
        clause = " ".join(json.dumps(target) for target in targets)
        self.registry["rules"]["rule:editable"]["allowed_targets"] = targets
        self.registry["rules"]["rule:editable"]["dsl"] = (
            "rule editable:\n"
            f"  block write file \"/task/**\" if AGENT unless target-one-of {clause}\n"
            "  because \"exact P0\"\n"
        )
        registry_bytes = json.dumps(self.registry).encode()
        (self.generated / "rule-registry.json").write_bytes(registry_bytes)
        result = json.loads((self.generated / "result.json").read_text(encoding="utf-8"))
        result["hashes"]["rule_registry_sha256"] = digest(registry_bytes)
        (self.generated / "result.json").write_text(json.dumps(result), encoding="utf-8")

        recovery = self.bind()
        with self.assertRaisesRegex(ExpansionDenied, "no remaining expansion slot"):
            with recovery.expand(
                self.event,
                approved_operation="write",
                approved_target="/task/report.txt",
            ):
                self.fail("a sixth file target acquired a rule edit")

    def test_exact_exec_expansion_uses_target_one_of_and_restores_p0(self) -> None:
        recovery = self.bind()
        recovery.p0_rules["rule:exec"] = {
            "rule_hash": "exec-p0", "state": "active", "revision": 0, "source_rule_id": 7,
        }
        event = self.event | {
            "pid": 13, "ppid": 12,
            "rule": {"name": "exec"}, "source_rule_id": 7, "rule_revision": 0,
            "rule_digest": "exec-p0", "op": "exec", "target": "/task/runtime/bin/pytest",
        }
        recovery.query_rule = Mock(return_value=recovery.p0_rules["rule:exec"])
        applied = {"rule_hash": "exec-expanded", "state": "active", "revision": 1, "source_rule_id": 7}
        restored = {"rule_hash": "exec-p0", "state": "active", "revision": 2, "source_rule_id": 7}
        recovery._edit = Mock(side_effect=[({"operation": "EDIT"}, applied), ({"operation": "EDIT"}, restored)])

        with recovery.expand(
            event, approved_operation="exec", approved_target="/task/runtime/bin/pytest",
        ):
            pass

        first_fragment = recovery._edit.call_args_list[0].args[2]
        self.assertIn(
            'unless target-one-of "/task/runtime/bin/pytest" "/task/runtime/bin/task-agent"',
            first_fragment,
        )
        self.assertEqual(recovery._edit.call_args_list[1].args[2], self.registry["rules"]["rule:exec"]["dsl"])

    def test_exec_expansion_rejects_unbound_child_or_different_path(self) -> None:
        recovery = self.bind()
        recovery.p0_rules["rule:exec"] = {
            "rule_hash": "exec-p0", "state": "active", "revision": 0, "source_rule_id": 7,
        }
        event = self.event | {
            "pid": 13, "ppid": 99,
            "rule": {"name": "exec"}, "source_rule_id": 7, "rule_revision": 0,
            "rule_digest": "exec-p0", "op": "exec", "target": "/task/runtime/bin/pytest",
        }
        with self.assertRaisesRegex(ExpansionDenied, "does not belong"):
            with recovery.expand(
                event, approved_operation="exec", approved_target="/task/runtime/bin/pytest",
            ):
                self.fail("unbound child acquired a rule edit")
        event["ppid"] = 12
        recovery.query_rule = Mock(return_value=recovery.p0_rules["rule:exec"])
        applied = {"rule_hash": "exec-expanded", "state": "active", "revision": 1, "source_rule_id": 7}
        restored = {"rule_hash": "exec-p0", "state": "active", "revision": 2, "source_rule_id": 7}
        recovery._edit = Mock(side_effect=[({"operation": "EDIT"}, applied), ({"operation": "EDIT"}, restored)])
        with recovery.expand(
            event, approved_operation="exec", approved_target="/task/runtime/bin/pytest",
        ):
            pass
        with self.assertRaisesRegex(ExpansionDenied, "exact host-authorized"):
            with recovery.expand(
                event, approved_operation="exec", approved_target="/task/runtime/bin/npm",
            ):
                self.fail("different path acquired a rule edit")

    def test_exec_identity_expansion_accepts_kernel_basename_and_restores(self) -> None:
        self.registry["rules"]["rule:exec"].update({
            "edit_mode": "allowlist-identities",
            "allowed_targets": ["node"],
            "dsl": 'rule exec:\n  block exec "*" if AGENT unless target "node"\n  because "exact exec P0"\n',
        })
        registry_bytes = json.dumps(self.registry).encode()
        (self.generated / "rule-registry.json").write_bytes(registry_bytes)
        result = json.loads((self.generated / "result.json").read_text(encoding="utf-8"))
        result["hashes"]["rule_registry_sha256"] = digest(registry_bytes)
        (self.generated / "result.json").write_text(json.dumps(result), encoding="utf-8")
        recovery = self.bind()
        recovery.p0_rules["rule:exec"] = {
            "rule_hash": "python-p0", "state": "active", "revision": 0, "source_rule_id": 9,
        }
        event = self.event | {
            "pid": 99, "ppid": 55, "session_root": 12, "rule": {"name": "exec"}, "source_rule_id": 9,
            "rule_revision": 0, "rule_digest": "python-p0", "op": "exec",
            "target": "/usr/local/bin/python3",
        }
        recovery.query_rule = Mock(return_value=recovery.p0_rules["rule:exec"])
        applied = {"rule_hash": "python-expanded", "state": "active", "revision": 1, "source_rule_id": 9}
        restored = {"rule_hash": "python-p0", "state": "active", "revision": 2, "source_rule_id": 9}
        recovery._edit = Mock(side_effect=[({"operation": "EDIT"}, applied), ({"operation": "EDIT"}, restored)])

        with recovery.expand(event, approved_operation="exec", approved_target="python3"):
            pass

        self.assertIn(
            'unless target-one-of "node" "python3"', recovery._edit.call_args_list[0].args[2]
        )
        self.assertEqual(
            recovery._edit.call_args_list[1].args[2], self.registry["rules"]["rule:exec"]["dsl"]
        )
