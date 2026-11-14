from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_experiment
import run_policy_llm_replay
from validate_benchmark import validate


class BenchmarkTest(unittest.TestCase):
    def test_static_contract_and_matrix(self):
        result = validate()
        self.assertTrue(result["ok"])
        self.assertEqual(result["scenario_count"], 5)
        self.assertEqual(result["runtime_decisions"], 15)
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
        self.assertTrue(all(row["matched_rule"]["mutable_at_runtime"] for row in blind))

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

if __name__ == "__main__":
    unittest.main()
