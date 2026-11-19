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
            ["file-permissions", "network-intent", "runtime-profile"],
        )
        self.assertTrue(all(slot["required"] for slot in self.package["slots"]))

    def test_candidate_rejects_unknown_or_private_file_permissions(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        with self.assertRaisesRegex(ValueError, "workspace evidence"):
            tool.preview("file-permissions", {
                "initial_read": ["/etc/shadow"], "initial_write": [],
            })
        with self.assertRaisesRegex(ValueError, "private material"):
            tool.preview("file-permissions", {
                "initial_read": ["/var/tmp/coldstart-dev-build/src/input.txt",
                                 "/var/tmp/coldstart-dev-build/private/secret.txt"],
                "initial_write": ["/var/tmp/coldstart-dev-build/output/artifact.json"],
            })

    def test_candidate_rejects_unregistered_profile_and_network(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        with self.assertRaisesRegex(ValueError, "runtime profile"):
            tool.preview("runtime-profile", {"runtime_profile": "open-host"})
        with self.assertRaisesRegex(ValueError, "unregistered"):
            tool.preview("network-intent", {
                "mode": "allow_exact",
                "allowed_ipv4": ["127.0.0.1"],
            })

    def test_candidate_does_not_use_a_hidden_required_permission_oracle(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        candidate = tool.preview("file-permissions", {
            "initial_read": [], "initial_write": [],
        })
        self.assertEqual(candidate["parameters"], {"initial_read": [], "initial_write": []})

    def test_candidate_accepts_bounded_exact_initial_working_set(self) -> None:
        candidate = CandidateTool(self.package, self.scenario).preview("file-permissions", {
            "initial_read": ["/var/tmp/coldstart-dev-build/src/input.txt"],
            "initial_write": ["/var/tmp/coldstart-dev-build/output/artifact.json"],
        })
        self.assertEqual(candidate["slot_id"], "file-permissions")

    def test_network_candidate_adds_server_owned_evidence_reference(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        candidate = tool.preview("network-intent", {
            "mode": "deny_all",
            "allowed_ipv4": [],
        })
        self.assertEqual(candidate["slot_id"], "network-intent")
        self.assertEqual(candidate["parameters"]["evidence_refs"], ["authenticated_task"])
        with self.assertRaisesRegex(ValueError, "only mode and allowed_ipv4"):
            tool.preview("network-intent", {
                "mode": "deny_all", "allowed_ipv4": [], "evidence_refs": [],
            })
        online = json.loads(json.dumps(self.scenario))
        online["network_evidence"]["declared_ipv4"] = ["192.0.2.10"]
        allowed = CandidateTool(self.package, online).preview("network-intent", {
            "mode": "allow_exact", "allowed_ipv4": ["192.0.2.10"],
        })
        self.assertEqual(
            allowed["parameters"]["evidence_refs"],
            ["authenticated_task", "network_evidence"],
        )


if __name__ == "__main__":
    unittest.main()
