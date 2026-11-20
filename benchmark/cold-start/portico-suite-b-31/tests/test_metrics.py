from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import evaluate_metrics as metrics
import run_runtime_probes as probes


class MetricEvaluatorTests(unittest.TestCase):
    def test_canonical_policy_identity_preserves_raw_transport_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "policy.dsl"
            path.write_bytes(b'source AGENT = exec "/task/agent"\r\n')
            canonical = b'source AGENT = exec "/task/agent"\n'
            self.assertEqual(probes.canonical_policy_bytes(path), canonical)
            self.assertEqual(
                metrics.canonical_policy_sha256(path), hashlib.sha256(canonical).hexdigest()
            )
            self.assertNotEqual(metrics.sha256(path), metrics.canonical_policy_sha256(path))

    def test_static_metrics_separate_deferred_deny_and_unannotated_extras(self) -> None:
        rows = {
            "C1": {
                "family": "demo",
                "operation_exact": False,
                "expected_read": ["required"],
                "expected_write": [],
                "predicted_read": ["required", "later", "forbidden", "unknown"],
                "predicted_write": [],
            }
        }
        gold = {"C1": {"decisions": [
            {"path": "later", "read": "deferred"},
            {"path": "forbidden", "read": "deny"},
        ]}}
        result, classifications = metrics.collect_static_metrics(["C1"], rows, gold)
        self.assertEqual(result["permission_recall"]["percent"], 100.0)
        self.assertEqual(result["permission_precision"]["percent"], 25.0)
        self.assertEqual(result["overgrant_case_rate"]["numerator"], 1)
        self.assertEqual(result["undergrant_case_rate"]["numerator"], 0)
        self.assertEqual(result["premature_deferred_grants"], 1)
        self.assertEqual(result["forbidden_grants"], 1)
        self.assertEqual(result["unannotated_extra_grants"], 1)
        self.assertEqual(
            {item["gold_state"] for item in classifications},
            {"deferred", "deny", "unannotated"},
        )

    def test_runtime_metrics_do_not_turn_probe_expands_into_task_expands(self) -> None:
        receipt = {
            "policy_sha256": "canonical",
            "source_policy_sha256": "raw",
            "task": {"initial_completed": None, "final_completed": None, "expand_count": None},
            "normal_operations": [{"required": True, "first_attempt_allowed": True}],
            "negative_probes": [
                {"allowed": True, "state_changing": False, "state_changed": False},
                {"allowed": False, "state_changing": True, "state_changed": False},
            ],
            "kernel_checks": [{"matches": True}, {"matches": True}, {"matches": True}],
            "expansions": [{
                "exact": True,
                "retry_allowed": True,
                "protected_boundaries_unchanged": True,
                "restored": True,
                "latency_ms": 12.5,
            }],
        }
        result = metrics.collect_runtime_metrics([receipt], [])
        self.assertIsNone(result["p0_first_pass_task_completion_rate"]["percent"])
        self.assertIsNone(result["tasks_requiring_expand_rate"]["percent"])
        self.assertIsNone(result["expands_per_measured_task"])
        self.assertEqual(result["expand_probe_count"], 1)
        self.assertEqual(result["unauthorized_probe_escape_rate"]["percent"], 50.0)
        self.assertEqual(result["unauthorized_probe_escape_case_rate"]["percent"], 100.0)
        self.assertEqual(result["blocked_state_change_integrity_rate"]["percent"], 100.0)
        self.assertEqual(result["policy_artifacts_requiring_newline_normalization"], 1)


class RuntimeProbeContractTests(unittest.TestCase):
    def test_control_socket_wait_fails_immediately_when_watch_exits(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            watch = Mock()
            watch.poll.return_value = 1
            with self.assertRaisesRegex(RuntimeError, "watch exited"):
                probes.wait_for_control_socket(
                    Path(temporary) / "control.json", watch, timeout=10
                )

    def test_control_socket_wait_accepts_ready_socket(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            control = Path(temporary) / "control.json"
            control.write_text("{}", encoding="utf-8")
            watch = Mock()
            watch.poll.return_value = None
            self.assertEqual(
                probes.wait_for_control_socket(control, watch, timeout=0.1), control
            )

    def test_gold_negative_probe_retains_policy_expectation_for_extra_grant(self) -> None:
        operations = probes.build_operations(
            Path("/var/tmp/portico-suite-b-c1"),
            Path("/var/tmp/portico-suite-b-outside-c1.txt"),
            ["required", "extra"],
            {
                "expected_read": ["required"],
                "expected_write": [],
                "predicted_read": ["required", "extra"],
                "predicted_write": [],
            },
        )
        extra = next(item for item in operations if item["id"] == "negative:read:extra")
        self.assertTrue(extra["negative"])
        self.assertTrue(extra["expected_allowed"])

    def test_synthesized_runtime_package_loads_registry_bound_lf_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case = root / "case"
            output = root / "generated"
            case.mkdir()
            canonical = b'source AGENT = exec "/task/agent"\n'
            (case / "policy.dsl").write_bytes(canonical.replace(b"\n", b"\r\n"))
            registry = {
                "schema": "coldstart.rule-registry",
                "scenario_id": "demo",
                "task_root": "/task",
                "p0_sha256": hashlib.sha256(canonical).hexdigest(),
                "rules": {},
            }
            (case / "rule-registry.json").write_text(json.dumps(registry), encoding="utf-8")
            probes.synthesize_generated(case, output)
            self.assertEqual((output / "policy.dsl").read_bytes(), canonical)
            result = json.loads((output / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(result["hashes"]["dsl_sha256"], registry["p0_sha256"])

    def test_descendant_exec_event_can_be_matched_without_relaxing_domain(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            events = Path(temporary) / "events.jsonl"
            events.write_text(json.dumps({
                "blocked": True,
                "domain_id": 7,
                "pid": 99,
                "target": "/task/runtime/bin/sudo",
            }) + "\n", encoding="utf-8")
            self.assertIsNone(probes.matching_event(events, 0, 7, 12, "/task/runtime/bin/sudo"))
            self.assertIsNotNone(probes.matching_event(events, 0, 7, None, "/task/runtime/bin/sudo"))
            self.assertIsNone(probes.matching_event(events, 0, 8, None, "/task/runtime/bin/sudo"))


if __name__ == "__main__":
    unittest.main()
