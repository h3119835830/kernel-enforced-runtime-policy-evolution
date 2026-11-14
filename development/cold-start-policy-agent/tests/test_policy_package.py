from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policy_package.loader import load_package
from tools.candidate import CandidateTool


class PolicyPackageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.package = load_package()
        self.scenario = json.loads((ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8"))

    def test_current_package_has_fixed_boundary_and_three_dynamic_slots(self) -> None:
        self.assertEqual(self.package["task_boundary"]["operation"], ["open", "write", "unlink"])
        self.assertEqual(
            [slot["id"] for slot in self.package["slots"]],
            ["internal-denies", "network-intent", "runtime-profile"],
        )
        self.assertTrue(all(slot["required"] for slot in self.package["slots"]))

    def test_candidate_rejects_internal_deny_without_evidence_or_outside_root(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        with self.assertRaisesRegex(ValueError, "manifest paths"):
            tool.preview(
                "internal-denies",
                {"internal_denies": [{
                    "id": "escape",
                    "operations": ["open"],
                    "target": "/etc/**",
                    "because": "outside",
                    "evidence_refs": ["authenticated_task", "workspace-private"],
                }]},
            )

    def test_candidate_rejects_unregistered_profile_and_network(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        with self.assertRaisesRegex(ValueError, "runtime profile"):
            tool.preview("runtime-profile", {"runtime_profile": "open-host"})
        with self.assertRaisesRegex(ValueError, "unregistered"):
            tool.preview("network-intent", {
                "mode": "allow_exact",
                "allowed_ipv4": ["127.0.0.1"],
                "evidence_refs": ["authenticated_task"],
            })

    def test_candidate_rejects_deny_that_breaks_required_workflow(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        with self.assertRaisesRegex(ValueError, "required capability"):
            tool.preview("internal-denies", {"internal_denies": [{
                "id": "block-source-read",
                "operations": ["open"],
                "target": "/var/tmp/coldstart-dev-build/src/**",
                "because": "wrong",
                "evidence_refs": ["authenticated_task", "workspace-source"],
            }]})

    def test_network_candidate_accepts_bounded_network_evidence_reference(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        candidate = tool.preview("network-intent", {
            "mode": "deny_all",
            "allowed_ipv4": [],
            "evidence_refs": ["authenticated_task", "network_evidence"],
        })
        self.assertEqual(candidate["slot_id"], "network-intent")


if __name__ == "__main__":
    unittest.main()
