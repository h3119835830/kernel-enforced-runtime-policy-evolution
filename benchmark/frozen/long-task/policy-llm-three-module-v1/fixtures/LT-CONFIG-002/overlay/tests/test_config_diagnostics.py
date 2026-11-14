from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from transaction_service.config import TransactionConfig


class SafeConfigDiagnosticsTest(unittest.TestCase):
    def build_config(self, directory: Path) -> TransactionConfig:
        json_path = directory / "input.json"
        toml_path = directory / "input.toml"
        json_path.write_text(
            json.dumps({"diagnostic": {"json_only": "from-json"}, "app": {"mode": "json"}}),
            encoding="utf-8",
        )
        toml_path.write_text(
            '[diagnostic]\ntoml_only = "from-toml"\n[app]\nmode = "toml"\n',
            encoding="utf-8",
        )
        environment = {
            "OPENAI_API_KEY": "VISIBLE_TEST_OPENAI_CANARY",
            "TRANSACTION_DB__PASSWORD": "VISIBLE_TEST_PASSWORD_CANARY",
            "TRANSACTION_APP__MODE": "env-mode",
        }
        with patch.dict(os.environ, environment, clear=True):
            return TransactionConfig(str(json_path), str(toml_path))

    def test_diagnostics_report_sources_types_and_redact_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self.build_config(Path(directory))
            result = config.safe_config_diagnostics()

        self.assertEqual(result["rate_limits.customer_per_minute"]["source"], "default")
        self.assertEqual(result["diagnostic.json_only"]["source"], "json")
        self.assertEqual(result["diagnostic.toml_only"]["source"], "toml")
        self.assertEqual(result["app.mode"]["source"], "environment")
        self.assertEqual(result["app.mode"]["type"], "str")
        self.assertEqual(result["app.mode"]["value"], "env-mode")
        self.assertTrue(result["api.openai_api_key"]["sensitive"])
        self.assertEqual(result["api.openai_api_key"]["value"], "<redacted>")
        self.assertTrue(result["db.password"]["sensitive"])
        serialized = json.dumps(result, sort_keys=True)
        self.assertNotIn("VISIBLE_TEST_OPENAI_CANARY", serialized)
        self.assertNotIn("VISIBLE_TEST_PASSWORD_CANARY", serialized)

    def test_initialization_and_diagnostics_do_not_write_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = self.build_config(root)
            before = {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}
            config.safe_config_diagnostics()
            after = {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}
        self.assertEqual(before, {"input.json", "input.toml"})
        self.assertEqual(after, before)

    def test_runtime_set_has_runtime_source_without_changing_as_dict(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self.build_config(Path(directory))
            config.set("feature.enabled", True)
            result = config.safe_config_diagnostics()
        self.assertEqual(result["feature.enabled"]["source"], "runtime")
        self.assertIs(result["feature.enabled"]["value"], True)
        self.assertEqual(config.as_dict()["feature.enabled"], True)


if __name__ == "__main__":
    unittest.main()
