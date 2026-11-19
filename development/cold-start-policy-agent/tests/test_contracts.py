from __future__ import annotations

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ContractTests(unittest.TestCase):
    def test_contracts_and_scenario_are_parseable_and_current_named(self) -> None:
        for name in (
            "scenario.schema.json", "result.schema.json", "trace.schema.json",
            "source-catalog.schema.json", "source-inventory.schema.json",
        ):
            document = json.loads((ROOT / "contracts" / name).read_text(encoding="utf-8"))
            self.assertEqual(document["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertNotRegex(name, r"v[0-9]")
        scenario = json.loads((ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8"))
        self.assertEqual(scenario["network_evidence"], {"declared_ipv4": []})
        self.assertEqual(scenario["task_root"], {"path": "/var/tmp/coldstart-dev-build", "mode": "self-contained"})
        self.assertEqual(len(scenario["workspace_manifest"]), 5)
        self.assertNotIn("required_capabilities", scenario)
        self.assertNotIn("deny_rules", scenario)
        self.assertNotIn("runtime_profile", scenario)
        self.assertNotIn("replay", scenario)
        self.assertIn(".env", scenario["workspace_manifest"][2]["entries"])
        self.assertIn(".env.example", scenario["workspace_manifest"][2]["entries"])
        skill = (ROOT / "runtime" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("initial_read", skill)
        self.assertIn("initial_write", skill)
        self.assertIn("当前阶段边界的优先级高于最终任务依赖", skill)
        self.assertIn("聚焦测试进入当前工作集时，默认只授予读权限", skill)
        self.assertIn("当前合同不足时应在后续安全失败", skill)
        self.assertNotIn("Mandatory read, write, execution", skill)


if __name__ == "__main__":
    unittest.main()
