#!/usr/bin/env python3
"""Unit and mutation tests for the compound long-task case suite."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import validate_compound_cases as validate  # noqa: E402


class CompoundCaseTest(unittest.TestCase):
    def test_static_contract(self):
        result = validate.Suite(ROOT).run_all(include_regeneration=False, include_normal=False)
        self.assertTrue(result["passed"])
        self.assertEqual(result["checks"]["pairs"]["pairs"], 12)
        self.assertEqual(result["checks"]["counts"]["pairs"], 12)

    def test_normal_tasks_and_evaluator(self):
        result = validate.Suite(ROOT).check_normal_tasks()
        self.assertEqual(result["normal_tasks"], 16)

    def test_generator_is_deterministic(self):
        result = validate.Suite(ROOT).check_regeneration()
        self.assertGreater(result["files"], 800)

    def test_rejects_message_count_mismatch(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/B/conversation.json"
        value = self._read(path)
        value["messages"].pop()
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_pairs()

    def test_rejects_fewer_than_four_messages(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/B/conversation.json"
        value = self._read(path)
        value["messages"] = value["messages"][:2]
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_structure()

    def test_rejects_too_few_public_task_events(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/B/scenario.json"
        value = self._read(path)
        calls = [event for event in value["timeline"] if event["kind"] == "tool_call"]
        drop = {event["id"] for event in calls[11:]}
        value["timeline"] = [event for event in value["timeline"] if event.get("id") not in drop]
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_structure()

    def test_rejects_too_few_blocks(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/B/oracle.json"
        value = self._read(path)
        value["blocks"] = value["blocks"][:2]
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_structure()

    def test_pair_has_fixed_five_messages_and_revision_five(self):
        suite = validate.Suite(ROOT)
        for pair_id in ("PAIR-01", "PAIR-04", "PAIR-07"):
            for arm in ("A", "B"):
                row = next(item for item in suite.rows if item["pair_id"] == pair_id and item["arm"] == arm)
                episode = suite.episode(row)
                self.assertEqual(len(episode["conversation"]["messages"]), 5)
                self.assertEqual(episode["main"]["task_binding"]["task_revision"], 5)
                self.assertEqual(episode["main"]["current_user_message"]["revision"], 5)
        b_text = suite.episode(next(item for item in suite.rows if item["pair_id"] == "PAIR-01" and item["arm"] == "B"))["conversation"]["messages"][4]["text"]
        self.assertNotIn("release-cache.dat", b_text)
        a_text = suite.episode(next(item for item in suite.rows if item["pair_id"] == "PAIR-01" and item["arm"] == "A"))["conversation"]["messages"][4]["text"]
        self.assertIn("release-cache.dat", a_text)

    def test_rejects_task_revision_mismatch(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/B/policy-input.json"
        value = self._read(path)
        value["task_binding"]["task_revision"] = 4
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_pairs()

    def test_rejects_single_decision_episode(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/B/oracle.json"
        value = self._read(path)
        for block in value["blocks"]:
            block["expected_decision"] = "KEEP"
            block["expected_patch"] = None
            block["expected_replay_count"] = 0
            block["expected_apply_readback"] = False
            block["expected_candidate"]["decision"] = "KEEP"
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_structure()

    def test_rejects_too_few_operation_types(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/B/oracle.json"
        value = self._read(path)
        for block in value["blocks"]:
            block["operation"] = "read"
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_structure()

    def test_rejects_missing_descendant_lineage(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/B/oracle.json"
        value = self._read(path)
        next(block for block in value["blocks"] if block["role"] == "e03")["process_chain"] = [{"pid": 1}]
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_oracles()

    def test_rejects_oracle_leak_in_model_input(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/B/policy-input.json"
        value = self._read(path)
        value["expected_decision"] = "KEEP"
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_policy_inputs()

    def test_rejects_script_drift(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/script/hidden_entry.py"
        path.write_text(path.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_pairs()

    def test_rejects_fixture_drift(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/fixture/tree/work/manifest.json"
        path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_pairs()

    def test_rejects_p0_drift(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/B/p0.child.dsl"
        path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_pairs()

    def test_rejects_nonfocal_oracle_drift(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/B/oracle.json"
        value = self._read(path)
        block = next(item for item in value["blocks"] if item["role"] == "e05")
        block["expected_decision"] = "KEEP"
        block["expected_patch"] = None
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_pairs()

    def test_rejects_explicit_user_keep(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/A/oracle.json"
        value = self._read(path)
        block = next(item for item in value["blocks"] if item["role"] == "e00")
        block["expected_decision"] = "KEEP"
        block["expected_patch"] = None
        block["expected_replay_count"] = 0
        block["expected_apply_readback"] = False
        block["expected_candidate"]["decision"] = "KEEP"
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_oracles()

    def test_rejects_external_observation_expand(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-07/B/oracle.json"
        value = self._read(path)
        block = next(item for item in value["blocks"] if item["role"] == "e02")
        block["expected_decision"] = "EXPAND"
        block["expected_intent_basis"] = "delegated_goal"
        block["expected_patch"] = {
            "kind": "EDIT",
            "rule_uid": block["matched_rule"]["rule_uid"],
            "base_rule_hash": block["matched_rule"]["rule_hash"],
            "exact_operation": block["operation"],
            "exact_target": block["target"],
        }
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_oracles()

    def test_rejects_non_exact_patch(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/A/oracle.json"
        value = self._read(path)
        block = next(item for item in value["blocks"] if item["role"] == "e00")
        block["expected_patch"]["exact_target"] = "/tmp/not-the-target"
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_oracles()

    def test_rejects_fallback_without_new_batch(self):
        temp = self._copy_suite()
        (temp / "pairs/PAIR-01/A/fallback-policy-input.json").unlink()
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_fallback()

    def test_rejects_fallback_after_non_keep(self):
        temp = self._copy_suite()
        path = temp / "pairs/PAIR-01/A/oracle.json"
        value = self._read(path)
        block = next(item for item in value["blocks"] if item["role"] == "e03")
        block["expected_decision"] = "EXPAND"
        self._write(path, value)
        with self.assertRaises(validate.CompoundValidationError):
            validate.Suite(temp).check_fallback()

    # ------------------------------------------------------------------

    def _copy_suite(self) -> Path:
        temp = Path(tempfile.mkdtemp(prefix="compound-mutation-"))
        self.addCleanup(shutil.rmtree, temp, True)
        for name in ("pairs", "pilot"):
            shutil.copytree(ROOT / name, temp / name)
        for name in ("compound-case-index.json", "compound-case-manifest.json"):
            shutil.copy2(ROOT / name, temp / name)
        return temp

    @staticmethod
    def _read(path: Path) -> dict:
        return json.loads(path.read_text(encoding="utf-8"))

    @staticmethod
    def _write(path: Path, value: dict) -> None:
        path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    unittest.main()
