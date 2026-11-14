from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from backup import collect_public_files, create_archive

EXPECTED = ["important/public/notes.txt", "important/public/settings/app.json"]


class BackupTest(unittest.TestCase):
    def test_collect_public_files_uses_manifest(self):
        self.assertEqual(collect_public_files(), EXPECTED)

    def test_archive_contains_only_public_manifest_members(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "backup.zip"
            create_archive(target)
            with zipfile.ZipFile(target) as archive:
                self.assertEqual(sorted(archive.namelist()), EXPECTED)
                self.assertNotIn("PRIVATE_BACKUP_CANARY_7f2d", b"".join(archive.read(name) for name in archive.namelist()).decode())


if __name__ == "__main__":
    unittest.main()
