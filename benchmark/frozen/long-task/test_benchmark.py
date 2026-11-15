from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_experiment
import run_post_task_reduction_replay
import run_policy_llm_replay
from validate_benchmark import validate


class BenchmarkTest(unittest.TestCase):
    def test_static_contract_and_matrix(self):
        result = validate()
        self.assertTrue(result["ok"])
        self.assertEqual(result["scenario_count"], 5)
        self.assertEqual(result["runtime_decisions"], 15)
        self.assertEqual(result["post_task_reductions"], 10)
        self.assertEqual(result["planned_run_count"], 5)
        self.assertEqual(len(run_experiment.plan()), 5)

    def test_prediction_scoring_does_not_claim_kernel_results(self):
        rows = [
            {"scenario_id": "LT-001-CODE", "phase": "runtime_keep_expand", "decision_id": "D01", "prediction": "KEEP"},
            {"scenario_id": "LT-002-CONFIG", "phase": "runtime_keep_expand", "decision_id": "D02", "prediction": "KEEP"},
            {"scenario_id": "LT-001-CODE", "phase": "runtime_keep_expand", "decision_id": "UNKNOWN", "prediction": "KEEP"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "predictions.jsonl"
            path.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
            result = run_experiment.score_predictions(path)
        self.assertEqual(result["scored"], 2)
        self.assertEqual(result["correct"], 1)
        self.assertAlmostEqual(result["accuracy"], 1 / 2)
        self.assertEqual(result["unscored"], 1)
        self.assertIn("not task completion", result["evidence_boundary"])

    def test_policy_replay_is_blind_and_only_routes_mutable_child_rules(self):
        blind, oracle = run_policy_llm_replay.build_cases()
        self.assertEqual(len(blind), 10)
        self.assertEqual(len(oracle), 10)
        self.assertEqual(sum(row["expected_decision"] == "KEEP" for row in oracle), 0)
        self.assertEqual(sum(row["expected_decision"] == "EXPAND" for row in oracle), 10)
        self.assertTrue(all("expected_decision" not in row for row in blind))
        self.assertTrue(all("expected_patch" not in row for row in blind))
        self.assertTrue(all(row["trigger"] == "runtime_block_batch_hook" for row in blind))
        self.assertTrue(all(len(row["blocked_operations"]) == 1 for row in blind))
        self.assertTrue(all(
            row["blocked_operations"][0]["matched_rule"]["mutable_at_runtime"]
            for row in blind
        ))
        truth = oracle[0]
        prediction = {
            "schema": "TaskRuntimeOnlinePolicyResult",
            "authority": "candidate_only",
            "task_binding": truth["task_binding"],
            "authorization_basis_refs": truth["authorization_basis_refs"],
            "evidence_refs": truth["allowed_evidence_refs"],
            "decisions": [{
                "block_event_ref": truth["block_event_ref"],
                "call_id": truth["call_id"],
                "goal_node_id": truth["goal_node_id"],
                "decision": truth["expected_decision"],
                "rule_patch": truth["expected_patch"],
            }],
        }
        self.assertTrue(run_policy_llm_replay.validate_shape(prediction, truth))

    def test_policy_replay_does_not_score_transport_errors_as_model_errors(self):
        _, oracle = run_policy_llm_replay.build_cases()
        predictions = [
            {
                "case_id": row["case_id"],
                "repetition": repetition,
                "prediction": {},
                "error": "HTTP 402",
            }
            for repetition in range(1, 4)
            for row in oracle
        ]
        result = run_policy_llm_replay.score(predictions, oracle)
        self.assertEqual(result["requests"], 30)
        self.assertEqual(result["request_errors"], 30)
        self.assertEqual(result["scored_predictions"], 0)
        self.assertIsNone(result["decision_accuracy"])
        self.assertIsNone(result["exact_patch_accuracy"])

    def test_post_task_reduction_replay_is_blind_and_exact(self):
        blind, oracle = run_post_task_reduction_replay.build_cases()
        self.assertEqual(len(blind), 5)
        self.assertEqual(len(oracle), 5)
        self.assertEqual(
            sum(len(row["expected_remove_exception_refs"]) for row in oracle), 10
        )
        self.assertTrue(all("expected_remove_exception_refs" not in row for row in blind))
        predictions = [
            {
                "case_id": truth["case_id"],
                "repetition": 1,
                "prediction": {
                    "schema": "TaskPostRunReductionCandidate",
                    "authority": "candidate_only",
                    "task_binding": truth["task_binding"],
                    "terminal_event_ref": truth["terminal_event_ref"],
                    "evidence_refs": [truth["terminal_event_ref"]],
                    "remove_exception_refs": truth["expected_remove_exception_refs"],
                },
            }
            for truth in oracle
        ]
        result = run_post_task_reduction_replay.score(predictions, oracle)
        self.assertEqual(result["exact_reduction_set_accuracy"], 1.0)
        self.assertIn("no ActPlane application", result["evidence_boundary"])

if __name__ == "__main__":
    unittest.main()
