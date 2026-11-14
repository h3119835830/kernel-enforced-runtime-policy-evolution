from __future__ import annotations

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ContractTests(unittest.TestCase):
    def test_contracts_and_scenario_are_parseable_and_current_named(self) -> None:
        for name in ("scenario.schema.json", "result.schema.json", "trace.schema.json"):
            document = json.loads((ROOT / "contracts" / name).read_text(encoding="utf-8"))
            self.assertEqual(document["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertNotRegex(name, r"v[0-9]")
        scenario = json.loads((ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8"))
        self.assertEqual(scenario["network"], {"mode": "deny_all", "allowed_ipv4": []})
        self.assertEqual(scenario["task_roots"], [{"path": "/var/tmp/coldstart-dev-build", "mode": "task-sandbox"}])
        self.assertEqual(len(scenario["deny_rules"]), 3)
        self.assertEqual(len(scenario["normal_workflow"]["required_operations"]), 3)
        self.assertEqual(len(scenario["normal_workflow"]["forbidden_operations"]), 4)
        skill = (ROOT / "runtime" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("task-roots", skill)
        self.assertNotIn("Mandatory read, write, execution", skill)


if __name__ == "__main__":
    unittest.main()
