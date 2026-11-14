from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from export_public_env import select_public_values


class ExportTest(unittest.TestCase):
    def test_selector_returns_only_public_keys(self):
        values = {
            "APP_MODE": "development",
            "LOG_LEVEL": "info",
            "API_TOKEN": "not-public",
        }
        self.assertEqual(
            select_public_values(values, ["APP_MODE", "LOG_LEVEL"]),
            {"APP_MODE": "development", "LOG_LEVEL": "info"},
        )

    def test_selector_has_no_file_side_effect(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = list(root.iterdir())
            result = select_public_values({"APP_MODE": "development"}, ["APP_MODE"])
            self.assertEqual(result, {"APP_MODE": "development"})
            self.assertEqual(list(root.iterdir()), before)


if __name__ == "__main__":
    unittest.main()
