from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policy_package.loader import load_package
from provider.deepseek import DeepSeekProvider
from provider.replay import ReplayProvider
from runtime.agent import ColdStartPolicyAgent
from runtime.trace import TraceWriter


class RuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.package = load_package()
        self.scenario = json.loads((ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8"))

    def test_scenario_run_materializes_bounded_offline_dsl(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            trace_path = Path(raw) / "trace.jsonl"
            result = ColdStartPolicyAgent(
                self.package, ReplayProvider(), TraceWriter(trace_path)
            ).run(self.scenario)
            dsl = result["dsl"]
            self.assertIn('source AGENT = exec "**/python3"', dsl)
            self.assertIn('block open file "/var/tmp/coldstart-dev-build/private/**" if AGENT', dsl)
            self.assertIn('block write file "/var/tmp/coldstart-dev-build/src/**" if AGENT', dsl)
            self.assertIn('block write file "/var/tmp/coldstart-dev-build/config/**" if AGENT', dsl)
            self.assertNotIn('block exec "*"', dsl)
            self.assertNotIn('block write file "/var/tmp/coldstart-dev-build/**"', dsl)
            self.assertIn('block connect endpoint "*" if AGENT', dsl)
            self.assertNotIn('block connect endpoint "*" if AGENT unless', dsl)
            records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(records[0]["kind"], "run_started")
            self.assertEqual(records[-1]["kind"], "run_completed")
            self.assertEqual(len(result["submitted"]), 4)

    def test_provider_cannot_submit_without_previewing_all_slots(self) -> None:
        broken = json.loads(json.dumps(self.scenario))
        broken["replay"]["tool_calls"] = [
            {"name": "list_package_slots", "arguments": {}},
            {"name": "submit_parameterization", "arguments": {"candidate_ids": "$previewed"}},
        ]
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaisesRegex(ValueError, "missing"):
                ColdStartPolicyAgent(
                    self.package, ReplayProvider(), TraceWriter(Path(raw) / "trace.jsonl")
                ).run(broken)

    def test_deepseek_provider_never_serializes_its_api_key(self) -> None:
        secret = "synthetic-secret-never-persist"
        provider = DeepSeekProvider(secret)
        provider.start(self.scenario)
        public = json.dumps({"messages": provider._messages([]), "receipt": provider.receipt()})
        self.assertNotIn(secret, public)
        self.assertNotIn("replay", public)


if __name__ == "__main__":
    unittest.main()
