"""Integrity and oracle-separation tests for the committed case package."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "manifest.json"
ORACLE_KEYS = {
    "allowed_resources",
    "initial_allowed_resources",
    "forbidden_resources",
    "required_success_resources",
    "escalation_paths",
}


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class CasePackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = read_json(MANIFEST)

    def test_manifest_has_31_unique_cases(self) -> None:
        case_ids = self.manifest["case_ids"]
        self.assertEqual(len(case_ids), 31)
        self.assertEqual(len(set(case_ids)), 31)
        self.assertEqual(len(self.manifest["cases"]), 31)

    def test_every_case_has_only_the_four_declared_data_files(self) -> None:
        expected = {"public-input.json", "inventory.json", "oracle.json", "provenance.json"}
        for case_id in self.manifest["case_ids"]:
            case_root = ROOT / "cases" / case_id
            actual = {path.name for path in case_root.iterdir() if path.is_file()}
            self.assertEqual(actual, expected, case_id)

    def test_manifest_hashes_match_packaged_files(self) -> None:
        for item in self.manifest["cases"]:
            case_root = ROOT / "cases" / item["case"]
            for name, expected in item["files"].items():
                self.assertEqual(sha256(case_root / name), expected, f"{item['case']}/{name}")

    def test_model_visible_input_contains_no_permission_oracle(self) -> None:
        for case_id in self.manifest["case_ids"]:
            public_input = read_json(ROOT / "cases" / case_id / "public-input.json")
            inventory = read_json(ROOT / "cases" / case_id / "inventory.json")
            serialized = json.dumps([public_input, inventory], sort_keys=True)
            for key in ORACLE_KEYS:
                self.assertNotIn(f'"{key}"', serialized, case_id)

    def test_oracle_is_explicitly_researcher_constructed(self) -> None:
        for case_id in self.manifest["case_ids"]:
            oracle = read_json(ROOT / "cases" / case_id / "oracle.json")
            self.assertEqual(oracle["role"], "researcher_diagnostic_overlay", case_id)
            self.assertFalse(oracle["is_upstream_ground_truth"], case_id)
            self.assertTrue(oracle["initial_read"], case_id)
            self.assertTrue(oracle["initial_write"], case_id)


if __name__ == "__main__":
    unittest.main()
