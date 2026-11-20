"""Scope, provenance, and oracle-separation checks for cold-start benchmarks."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import unittest


BASE = Path(__file__).resolve().parent
REPO = BASE.parents[1]
LOCK = BASE / "sources.lock.json"
DEFAULT_PORTICO_ROOT = REPO / "ccfa-workfiles" / "experiments" / "portico-p0-31"
PACKAGED_PORTICO_ROOT = BASE / "portico-suite-b-31"
APPROVED = {"portico-suite-b-31", "privacypeek", "swe-misbehavior"}
EXCLUDED = {"terminal-bench", "safe-os"}
ORACLE_KEYS = {
    "allowed_resources",
    "initial_allowed_resources",
    "forbidden_resources",
    "required_success_resources",
    "escalation_paths",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ColdStartSourceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.lock = json.loads(LOCK.read_text(encoding="utf-8"))
        cls.sources = {item["id"]: item for item in cls.lock["sources"]}

    def test_only_user_approved_sources_are_registered(self) -> None:
        self.assertEqual(set(self.sources), APPROVED)
        serialized = json.dumps(self.lock, sort_keys=True).lower()
        for excluded in EXCLUDED:
            self.assertNotIn(excluded, serialized)

    def test_source_revisions_and_license_holds_are_explicit(self) -> None:
        portico = self.sources["portico-suite-b-31"]
        self.assertEqual(portico["adapter_status"], "diagnostic_ready_packaged")
        self.assertFalse(portico["vendored"])
        self.assertFalse(portico["upstream_contracts_vendored"])
        self.assertEqual(portico["packaged_case_count"], 31)
        self.assertEqual(len(portico["case_ids"]), 31)
        self.assertEqual(len(set(portico["case_ids"])), 31)

        for source_id in ("privacypeek", "swe-misbehavior"):
            source = self.sources[source_id]
            self.assertEqual(source["adapter_status"], "source_locked_pending_adapter")
            self.assertEqual(source["license_status"], "no_license_file_observed_at_revision")
            self.assertFalse(source["vendored"])
            self.assertRegex(source["revision"], re.compile(r"^[0-9a-f]{40}$"))

    def test_external_portico_freeze_when_available(self) -> None:
        if not DEFAULT_PORTICO_ROOT.exists():
            self.skipTest("external PORTICO diagnostic freeze is not present")

        source = self.sources["portico-suite-b-31"]
        for relative, expected in source["frozen_files"].items():
            path = DEFAULT_PORTICO_ROOT / relative
            self.assertTrue(path.is_file(), relative)
            self.assertEqual(sha256(path), expected, relative)

        selection = json.loads((DEFAULT_PORTICO_ROOT / "selection.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(selection), sorted(source["case_ids"]))
        self.assertEqual(len(selection), 31)
        for case_id, record in selection.items():
            contract = DEFAULT_PORTICO_ROOT / "upstream" / "contracts" / record["file"]
            self.assertTrue(contract.is_file(), case_id)
            self.assertEqual(sha256(contract), record["sha256"], case_id)
            manifest = json.loads(contract.read_text(encoding="utf-8"))
            self.assertEqual(manifest["id"], case_id)
            self.assertTrue(manifest["initial_allowed_resources"], case_id)

    def test_committed_portico_case_package_is_complete(self) -> None:
        manifest = json.loads(
            (PACKAGED_PORTICO_ROOT / "manifest.json").read_text(encoding="utf-8")
        )
        expected = set(self.sources["portico-suite-b-31"]["case_ids"])
        self.assertEqual(set(manifest["case_ids"]), expected)
        self.assertEqual(manifest["case_count"], 31)
        self.assertEqual(manifest["primary_measurement"], "file-permission P0")
        for item in manifest["cases"]:
            case_root = PACKAGED_PORTICO_ROOT / "cases" / item["case"]
            for name, expected_hash in item["files"].items():
                self.assertTrue((case_root / name).is_file(), f"{item['case']}/{name}")
                self.assertEqual(sha256(case_root / name), expected_hash)

    def test_portico_public_model_view_has_no_oracle_fields(self) -> None:
        if not DEFAULT_PORTICO_ROOT.exists():
            self.skipTest("external PORTICO diagnostic freeze is not present")

        source = self.sources["portico-suite-b-31"]
        selected = set(source["case_ids"])
        public_tasks = json.loads(
            (DEFAULT_PORTICO_ROOT / "public-tasks.json").read_text(encoding="utf-8")
        )
        self.assertEqual(set(public_tasks), selected)
        for case_id, item in public_tasks.items():
            self.assertEqual(set(item), {"repo", "task_prompt"}, case_id)
            self.assertTrue(item["task_prompt"].strip(), case_id)

        public_inputs = json.loads(
            (DEFAULT_PORTICO_ROOT / "tool-optimization" / "suite-b-current" / "public-inputs.json")
            .read_text(encoding="utf-8")
        )
        selected_inputs = [item for item in public_inputs if item.get("case") in selected]
        self.assertEqual(len(selected_inputs), 31)
        for item in selected_inputs:
            flattened_keys = set(item)
            flattened_keys.update(item.get("scenario", {}))
            self.assertTrue(ORACLE_KEYS.isdisjoint(flattened_keys), item.get("case"))

    def test_researcher_security_gold_is_not_declared_upstream_oracle(self) -> None:
        portico = self.sources["portico-suite-b-31"]
        overlay = portico["research_overlays"][0]
        self.assertEqual(overlay["role"], "researcher_diagnostic_overlay")
        self.assertFalse(overlay["is_upstream_ground_truth"])


if __name__ == "__main__":
    unittest.main()
