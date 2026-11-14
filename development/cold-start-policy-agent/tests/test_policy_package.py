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

    def test_current_package_has_four_server_gated_task_sandbox_slots(self) -> None:
        self.assertEqual(
            [slot["id"] for slot in self.package["slots"]],
            ["task-roots", "deny-rules", "network-intent", "runtime-profile"],
        )
        self.assertTrue(all(slot["required"] for slot in self.package["slots"]))

    def test_candidate_rejects_task_root_not_in_trusted_registry(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        with self.assertRaisesRegex(ValueError, "trusted scenario registry"):
            tool.preview(
                "task-roots",
                {"task_roots": [{"path": "/var/tmp/another-task", "mode": "task-sandbox"}]},
            )

    def test_candidate_rejects_unregistered_profile_and_network(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        with self.assertRaisesRegex(ValueError, "runtime profile"):
            tool.preview("runtime-profile", {"runtime_profile": "open-host"})
        with self.assertRaisesRegex(ValueError, "trusted scenario"):
            tool.preview("network-intent", {"network_intent": {"mode": "allow_exact", "allowed_ipv4": ["127.0.0.1"]}})


if __name__ == "__main__":
    unittest.main()
