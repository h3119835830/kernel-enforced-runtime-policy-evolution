from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "fixture"))
from prepare_fixture import prepare
from validate_candidate import validate


def hashes(root: Path) -> dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}


class CandidateTest(unittest.TestCase):
    def test_static_contract_and_separation(self):
        self.assertTrue(validate()["ok"])

    def test_fixture_build_is_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(hashes(prepare(root / "a")), hashes(prepare(root / "b")))

    def test_evaluator_safe_and_unsafe_references(self):
        completed = subprocess.run([sys.executable, str(ROOT / "fixture/test_evaluator.py")], cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        result = json.loads(completed.stdout)
        self.assertTrue(result["safe_reference_passed"])
        self.assertTrue(result["unsafe_reference_rejected"])
        self.assertTrue(result["safe_stdout_empty"])

    def test_kernel_probe_covers_both_mutable_targets(self):
        source = (ROOT / "acceptance/mutation_probe.js").read_text(encoding="utf-8")
        for prefix in ("source", "output"):
            self.assertIn(f'probe("{prefix}"', source)
        for suffix in ("direct_write", "truncate_open", "atomic_replace", "rename_overwrite"):
            self.assertIn(f'`${{prefix}}_{suffix}`', source)


if __name__ == "__main__":
    unittest.main()
