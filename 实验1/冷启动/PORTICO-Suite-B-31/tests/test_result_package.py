"""Integrity checks for the committed experiment-result package."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ResultPackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = read_json(ROOT / "run-manifest.json")
        cls.summary = read_json(ROOT / "summary.json")

    def test_scope_is_explicitly_cold_start_file_p0(self) -> None:
        self.assertEqual(self.manifest["experiment"], "实验1")
        self.assertEqual(self.manifest["dimension"], "冷启动")
        self.assertEqual(self.manifest["primary_measurement"]["resource"], "file")
        self.assertEqual(self.manifest["primary_measurement"]["policy_phase"], "P0")

    def test_has_31_complete_result_cases(self) -> None:
        self.assertEqual(self.manifest["case_count"], 31)
        self.assertEqual(len(set(self.manifest["case_ids"])), 31)
        self.assertEqual(len(self.manifest["cases"]), 31)
        for item in self.manifest["cases"]:
            self.assertEqual(item["generation_status"], "generated", item["case"])
            self.assertEqual(len(item["files"]), 10, item["case"])

    def test_evidence_hashes_match(self) -> None:
        for relative, expected in self.manifest["evidence_hashes"].items():
            path = ROOT / relative
            self.assertTrue(path.is_file(), relative)
            self.assertEqual(sha256(path), expected, relative)

    def test_task_completion_and_task_real_expand_remain_unmeasured(self) -> None:
        runtime = self.summary["runtime"]
        self.assertEqual(runtime["p0_first_pass_task_completion_rate"]["denominator"], 0)
        self.assertEqual(runtime["post_expand_task_completion_rate"]["denominator"], 0)
        self.assertEqual(runtime["tasks_requiring_expand_rate"]["denominator"], 0)
        self.assertIsNone(runtime["expands_per_measured_task"])

    def test_no_private_workspace_path_is_published(self) -> None:
        for path in ROOT.rglob("*"):
            if path.is_file() and path.suffix.lower() in {".json", ".jsonl", ".md", ".log", ".txt", ".dsl", ".yaml"}:
                text = path.read_text(encoding="utf-8-sig")
                self.assertNotIn("ccfa-workfiles", text, str(path.relative_to(ROOT)))
                self.assertNotIn("C:\\Users\\happy", text, str(path.relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
