from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate_contract import load, validate, validate_case


class ContractTest(unittest.TestCase):
    def test_valid_fixture_and_all_rejections(self):
        result = validate()
        self.assertTrue(result["ok"])
        self.assertEqual(result["valid_fixture_count"], 1)
        self.assertEqual(result["rejected_fixture_count"], 10)

    def test_contract_makes_no_experiment_result_claim(self):
        manifest = load("benchmark-manifest.json")
        self.assertEqual(manifest["scenario_count"], 0)
        self.assertEqual(manifest["planned_run_count"], 0)
        self.assertIn("no_model_or_kernel_results", manifest["status"])

    def test_valid_fixture_is_explicitly_contract_only(self):
        case = load("fixtures/valid/sequential-task-expand.json")
        self.assertTrue(validate_case(case))
        self.assertEqual(case["input"]["trigger"], "runtime_block_hook")
        self.assertNotIn("mode", case["input"])


if __name__ == "__main__":
    unittest.main()
