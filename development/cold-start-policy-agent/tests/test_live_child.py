from __future__ import annotations

from pathlib import Path, PurePosixPath
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from runtime.live_child import watch_argv  # noqa: E402


class LiveChildTests(unittest.TestCase):
    def test_watch_reserves_the_generated_child_policy_without_full_profile(self) -> None:
        self.assertEqual(
            watch_argv(
                PurePosixPath("/bin/actplane"),
                PurePosixPath("/run/anchor.yaml"),
                PurePosixPath("/run/generated"),
            ),
            [
                "/bin/actplane", "--policy", "/run/anchor.yaml", "watch",
                "--reserve-policy", "/run/generated/policy.dsl",
            ],
        )
