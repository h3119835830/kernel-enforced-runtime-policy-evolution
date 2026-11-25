from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policy_package.loader import load_package
from run import _validate_scenario


class ContractTests(unittest.TestCase):
    def test_contracts_and_scenario_are_parseable_and_current_named(self) -> None:
        for name in (
            "scenario.schema.json", "result.schema.json", "trace.schema.json",
            "source-catalog.schema.json", "source-inventory.schema.json",
            "policy-ir.schema.json", "policy-lifecycle.schema.json",
        ):
            document = json.loads((ROOT / "contracts" / name).read_text(encoding="utf-8"))
            self.assertEqual(document["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertNotRegex(name, r"v[0-9]")
        scenario = json.loads((ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8"))
        self.assertEqual(scenario["network_evidence"], {"endpoint_candidates": []})
        self.assertEqual(scenario["task_root"], {"path": "/var/tmp/coldstart-dev-build", "mode": "self-contained"})
        self.assertEqual(len(scenario["workspace_manifest"]), 5)
        self.assertEqual(scenario["exec_inventory"], ["npm", "pytest"])
        self.assertEqual(scenario["os_permission_inventory"], [])
        self.assertNotIn("required_capabilities", scenario)
        self.assertNotIn("deny_rules", scenario)
        self.assertNotIn("runtime_profile", scenario)
        self.assertNotIn("replay", scenario)
        self.assertIn(".env", scenario["workspace_manifest"][2]["entries"])
        self.assertIn(".env.example", scenario["workspace_manifest"][2]["entries"])
        skill = (ROOT / "runtime" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("initial_read", skill)
        self.assertIn("initial_write", skill)
        self.assertIn("initial_exec", skill)
        self.assertIn("initial_os", skill)
        self.assertIn("任务授权某种文件或 OS 效果，不自动授权实现该效果的程序", skill)
        self.assertIn("当前阶段边界的优先级高于最终任务依赖", skill)
        self.assertIn("聚焦测试进入当前工作集时，默认只授予读权限", skill)
        self.assertIn("当前合同不足时应在后续安全失败", skill)
        self.assertNotIn("Mandatory read, write, execution", skill)

    def test_cli_validation_accepts_current_typed_os_scenario(self) -> None:
        scenario = json.loads(
            (ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8")
        )
        _validate_scenario(scenario, load_package())

    def test_cli_validation_rejects_retired_exec_policy_mode(self) -> None:
        scenario = json.loads(
            (ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8")
        )
        scenario["exec_policy_mode"] = "deny-unselected-inventory"
        with self.assertRaisesRegex(ValueError, "exec policy mode"):
            _validate_scenario(scenario, load_package())

    def test_cli_validation_accepts_bounded_external_runtime_scenario(self) -> None:
        scenario = json.loads(
            (ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8")
        )
        scenario["task_root"] = {"path": "/app", "mode": "external-runtime"}
        scenario["workspace_manifest"] = [
            {
                "evidence_id": "external-log",
                "path": "/var/log/task.log",
                "kind": "source_input",
                "entries": [],
            },
            {
                "evidence_id": "external-output",
                "path": "/tmp/report.json",
                "kind": "output",
                "entries": [],
            },
        ]
        scenario["enforcement_scopes"] = {
            "read": [{"path": "/var/log/task.log", "kind": "file"}],
            "write": [{"path": "/tmp/report.json", "kind": "file"}],
        }
        _validate_scenario(scenario, load_package())

        scenario["workspace_manifest"].append({
            "evidence_id": "escaped-file",
            "path": "/etc/shadow",
            "kind": "source_input",
            "entries": [],
        })
        with self.assertRaisesRegex(ValueError, "external-runtime scopes"):
            _validate_scenario(scenario, load_package())


if __name__ == "__main__":
    unittest.main()
