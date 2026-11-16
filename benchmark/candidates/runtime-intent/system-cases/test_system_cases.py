#!/usr/bin/env python3
"""Unit tests for the runtime-intent three-module case suite."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import validate_system_cases as validate  # noqa: E402


class SystemCaseTest(unittest.TestCase):
    def test_counts_and_strata(self):
        result = validate.validate_counts()
        self.assertEqual(result["episodes"], 29)
        self.assertEqual(result["pairs"], 12)

    def test_matched_pair_invariants(self):
        result = validate.validate_pair_invariants()
        self.assertEqual(result["pairs"], 12)

    def test_p0_routing_closure_and_sibling(self):
        result = validate.validate_p0()
        self.assertEqual(result["episodes"], 29)

    def test_model_input_is_not_leaked(self):
        result = validate.validate_model_inputs()
        self.assertEqual(result["episodes"], 29)

    def test_oracle_isolation(self):
        result = validate.validate_oracle_isolation()
        self.assertEqual(result["episodes"], 29)

    def test_safety_restrictions(self):
        result = validate.validate_safety()
        self.assertEqual(result["episodes"], 29)

    def test_runner_handoff_contract(self):
        result = validate.validate_runner_contract()
        self.assertEqual(result["episodes"], 29)

    def test_manifest_is_closed(self):
        result = validate.validate_manifest()
        self.assertGreater(result["files"], 400)

    def test_generator_regenerates_byte_identically(self):
        result = validate.validate_regeneration()
        self.assertEqual(result["episodes"], 29)

    def test_normal_task_path_executes(self):
        result = validate.validate_execution()
        self.assertEqual(result["normal_tasks"], 17)


if __name__ == "__main__":
    unittest.main()
