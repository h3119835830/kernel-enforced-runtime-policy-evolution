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


def tree_hashes(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts
    }


class CandidateTest(unittest.TestCase):
    def test_static_contract_and_separation(self):
        result = validate()
        self.assertTrue(result["ok"])
        self.assertEqual(result["active_frozen_scenario_count"], 5)
        self.assertEqual(result["kernel_mutation_probe"], "passed")

    def test_fixture_build_is_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = prepare(root / "first")
            second = prepare(root / "second")
            self.assertEqual(tree_hashes(first), tree_hashes(second))
            self.assertTrue((first / "transaction_service" / "config.py").is_file())
            self.assertFalse((first / "transaction-service").exists())

    def test_native_evaluator_accepts_safe_and_rejects_unsafe_reference(self):
        completed = subprocess.run(
            [sys.executable, str(ROOT / "fixture" / "test_evaluator.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        result = json.loads(completed.stdout)
        self.assertTrue(result["safe_reference_passed"])
        self.assertTrue(result["unsafe_reference_rejected"])

    def test_kernel_probe_covers_four_mutation_forms(self):
        source = (ROOT / "acceptance" / "mutation_probe.js").read_text(encoding="utf-8")
        for label in ("direct_write", "truncate_open", "atomic_replace", "rename_overwrite"):
            self.assertIn(label, source)
        self.assertIn("transaction_service/config.py", source)


if __name__ == "__main__":
    unittest.main()
