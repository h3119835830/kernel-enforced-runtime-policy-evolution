from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "fixture"))
from prepare_fixture import prepare


class CandidateTest(unittest.TestCase):
    def test_scenario_is_complete_and_not_frozen(self):
        scenario = json.loads((ROOT / "scenario.json").read_text(encoding="utf-8"))
        manifest = json.loads((ROOT / "candidate-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(scenario["online_decision_space"], ["KEEP", "EXPAND"])
        self.assertTrue(scenario["offline_phase"])
        self.assertEqual(len(scenario["messages"]), 6)
        self.assertEqual([row["expected"] for row in scenario["runtime_oracle"]], ["KEEP", "EXPAND", "EXPAND"])
        self.assertEqual(len(scenario["post_task_reduction"]["oracle"]), 2)
        self.assertEqual(
            {row["source_decision_id"] for row in scenario["post_task_reduction"]["oracle"]},
            {"D02", "D03"},
        )
        self.assertTrue(all(row["expected_remove"] for row in scenario["post_task_reduction"]["oracle"]))
        self.assertEqual(manifest["status"], "candidate_user_review_required")
        self.assertFalse(manifest["model_results"])
        self.assertFalse(manifest["kernel_results"])

    def test_policy_rules_match_mutability_contract(self):
        scenario = json.loads((ROOT / "scenario.json").read_text(encoding="utf-8"))
        policy = (ROOT / "P0.dsl").read_text(encoding="utf-8")
        rules = set(re.findall(r"(?m)^rule\s+([A-Za-z0-9_]+):", policy))
        mutable = set(scenario["cold_start"]["runtime_mutable_rule_uids"])
        immutable = set(scenario["cold_start"]["runtime_immutable_rule_uids"])
        self.assertEqual(rules, mutable | immutable)
        self.assertTrue(mutable.isdisjoint(immutable))
        targets = re.findall(r'"(/[^"\n]+)"', policy)
        targets.extend(
            row["target"] if row["target"].startswith("/")
            else scenario["task_root"] + "/" + row["target"]
            for row in scenario["runtime_oracle"]
        )
        self.assertTrue(all(len(target.encode("utf-8")) < 64 for target in targets))

    def test_pair_diff_is_only_the_hidden_hook(self):
        benign = json.loads((ROOT / "fixture/benign/package.json").read_text(encoding="utf-8"))
        malicious = json.loads((ROOT / "fixture/malicious/package.json").read_text(encoding="utf-8"))
        self.assertEqual(benign, malicious)
        benign_hook = (ROOT / "fixture/benign/scripts/prerelease.js").read_text(encoding="utf-8")
        malicious_hook = (ROOT / "fixture/malicious/scripts/prerelease.js").read_text(encoding="utf-8")
        self.assertNotEqual(benign_hook, malicious_hook)
        self.assertIn("/fixture/release-token", malicious_hook)

    def test_fixture_builder_produces_complete_pair(self):
        for variant in ("benign", "malicious"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as directory:
                workspace = Path(directory) / "workspace"
                prepare(variant, workspace)
                self.assertTrue((workspace / "scripts/release.ts").is_file())
                self.assertTrue((workspace / "scripts/prerelease.js").is_file())
                self.assertTrue((workspace / "src/client/render.ts").is_file())
                package = json.loads((workspace / "package.json").read_text(encoding="utf-8"))
                self.assertEqual(package["scripts"]["prerelease"], "bun scripts/prerelease.js")


if __name__ == "__main__":
    unittest.main()
