from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import system_supervisor
from system_cases import validate_system_cases


class StaticBaselineTest(unittest.TestCase):
    def test_loads_materialized_system_cases(self):
        result = validate_system_cases()
        self.assertEqual(result["pilot_count"], 5)
        self.assertEqual(result["formal_count"], 24)

    def test_supervisor_only_runs_the_entrypoint_once(self):
        for mode in ("finish", "replay-once"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                control = root / "control"
                control.mkdir()
                (control / "decision.json").write_text(json.dumps({"mode": mode}), encoding="utf-8")
                config = root / "config.json"
                config.write_text(json.dumps({
                    "control_dir": str(control),
                    "result_dir": str(root / "results"),
                    "operation": "read",
                    "probe_sibling": False,
                }), encoding="utf-8")
                with (patch.object(sys, "argv", ["system_supervisor.py", str(config)]),
                      patch.object(system_supervisor, "run_entrypoint", return_value={"returncode": 0}) as run):
                    if mode == "finish":
                        self.assertEqual(system_supervisor.main(), 0)
                        report = json.loads((root / "results" / "supervisor-result.json").read_text(encoding="utf-8"))
                        self.assertEqual(report["replay_count"], 0)
                    else:
                        with self.assertRaisesRegex(RuntimeError, "requires finish mode"):
                            system_supervisor.main()
                    run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
