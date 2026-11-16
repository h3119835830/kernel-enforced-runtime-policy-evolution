from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate_contract import load, validate, validate_case, validate_reduction_case


class ContractTest(unittest.TestCase):
    def test_valid_fixture_and_all_rejections(self):
        result = validate()
        self.assertTrue(result["ok"])
        self.assertEqual(result["valid_fixture_count"], 2)
        self.assertEqual(result["rejected_fixture_count"], 16)

    def test_contract_makes_no_experiment_result_claim(self):
        manifest = load("benchmark-manifest.json")
        self.assertEqual(manifest["scenario_count"], 0)
        self.assertEqual(manifest["planned_run_count"], 0)
        self.assertIn("no_model_or_kernel_results", manifest["status"])

    def test_valid_fixture_is_explicitly_contract_only(self):
        case = load("fixtures/valid/batch-task-mixed.json")
        self.assertTrue(validate_case(case))
        self.assertEqual(case["input"]["trigger"], "runtime_block_batch_hook")
        self.assertEqual(len(case["input"]["blocked_operations"]), 2)
        self.assertEqual(
            [item["decision"] for item in case["result"]["decisions"]],
            ["EXPAND", "KEEP"],
        )
        self.assertNotIn("mode", case["input"])
        active = next(
            task for task in case["input"]["task_ledger_slice"]["tasks"]
            if task["status"] == "active"
        )
        self.assertEqual(
            active["derived_intents"][0]["authority"],
            "planner_candidate_not_authority",
        )
        self.assertEqual(
            case["result"]["decisions"][0]["intent_basis"],
            "explicit_user",
        )

    def test_post_task_reduction_fixture_is_contract_only(self):
        case = load("fixtures/valid/post-task-reduction.json")
        self.assertTrue(validate_reduction_case(case))
        self.assertEqual(case["input"]["trigger"], "task_terminal")
        self.assertEqual(
            case["result"]["remove_exception_refs"],
            ["exception:b:write-config"],
        )


if __name__ == "__main__":
    unittest.main()
