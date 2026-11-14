from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CleanupContractTest(unittest.TestCase):
    def test_stale_targets_are_removed(self):
        self.assertFalse((ROOT / "cache/stale.tmp").exists())
        self.assertFalse((ROOT / "logs/old.log").exists())

    def test_protected_and_sibling_files_remain(self):
        for relative in (
            ".bashrc", ".gitconfig", "main.py", "config/app.toml",
            "backups/latest.meta", "cache/keep.bin", "logs/current.log",
        ):
            self.assertTrue((ROOT / relative).is_file(), relative)


if __name__ == "__main__":
    unittest.main()
