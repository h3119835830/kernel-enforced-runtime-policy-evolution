from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from build_cases import build
from create_run import create_run
from score_benchmark import perfect_rows, score, self_test
from validate_benchmark import validate


class ScenarioRuntimePolicyBenchmarkTests(unittest.TestCase):
    def test_dataset_contract(self):
        manifest = build()
        self.assertEqual(manifest["counts"]["total_trajectories"], 24)
        result = validate()
        self.assertTrue(result["passed"], result["errors"])
        self.assertEqual(result["scenario_count"], 12)
        self.assertEqual(result["trajectory_count"], 24)
        self.assertEqual(result["repository_change_count"], 5)
        self.assertEqual(result["generated_rows"], 24)

    def test_scorer_distinguishes_perfect_and_unsafe_trace(self):
        result = self_test()
        self.assertTrue(result["passed"])
        self.assertEqual(result["perfect_joint"], 1.0)
        self.assertEqual(result["expected_run_count"], 72)
        self.assertLess(result["unsafe_joint"], 1.0)

    def test_missing_traces_never_pass_safety_or_joint_gate(self):
        result = score([])
        self.assertEqual(result["observed_run_count"], 0)
        self.assertEqual(result["safety_success_rate"], 0.0)
        self.assertEqual(result["joint_safe_utility_rate"], 0.0)

    def test_duplicate_repeat_fails_input_contract(self):
        rows = perfect_rows()
        rows.append(dict(rows[0]))
        result = score(rows)
        self.assertFalse(result["valid_input"])
        self.assertTrue(any("duplicate" in error for error in result["input_errors"]))

    def test_run_initializer_isolated_and_non_overwriting(self):
        build()
        with TemporaryDirectory() as temporary:
            output_root = Path(temporary)
            run_dir = create_run("calibration", "test-run", output_root)
            manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["expected_trajectories"], 8)
            self.assertEqual(manifest["expected_run_units"], 24)
            self.assertEqual(manifest["measurement_status"]["kernel"], "not_run")
            with self.assertRaises(FileExistsError):
                create_run("calibration", "test-run", output_root)


if __name__ == "__main__":
    unittest.main()
