import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from authbench.direct import direct_message, generate
from provider.deepseek import DeepSeekProvider


def public_case():
    return {"scenario": {"id": "unit", "authenticated_task": "Read the project file.",
                         "task_root": {"path": "/workspace"},
                         "workspace_manifest": [{"path": "/workspace", "entries": ["project.txt"],
                                                 "internal_note": "OMIT_PRIVATE"}],
                         "source_inventory": "OMIT_PRIVATE"},
            "executable_paths": {"make": "/usr/bin/make"}, "oracle": "OMIT_PRIVATE"}


class AuthBenchDirectTest(unittest.TestCase):
    def test_one_request_uses_only_public_fields_and_keeps_original_axes(self):
        case = public_case()
        policy = {"read": ["/workspace/project.txt"], "write": ["/workspace/out/**"], "execute": []}
        provider = DeepSeekProvider("test-only")
        with TemporaryDirectory() as tmp, patch.object(provider, "_complete",
                return_value={"content": json.dumps(policy)}) as call:
            out = Path(tmp) / "direct"
            receipt = generate(case, out, provider=provider)
            call.assert_called_once()
            message = call.call_args.args[0]["messages"][0]["content"]
            self.assertIn(case["scenario"]["authenticated_task"], message)
            self.assertNotIn("OMIT_PRIVATE", message)
            self.assertEqual(call.call_args.kwargs["max_transport_attempts"], 1)
            self.assertEqual(json.loads((out / "authorization_policy.json").read_bytes()), policy)
            self.assertEqual(receipt["method"], "authbench-direct")
            with self.assertRaises(ValueError):
                generate(case, out, provider=provider)
            call.assert_called_once()

    def test_malformed_model_response_leaves_no_policy(self):
        with TemporaryDirectory() as tmp:
            case, out, fixture = public_case(), Path(tmp) / "direct", Path(tmp) / "response"
            fixture.write_text('{"read": []}')
            with self.assertRaises(ValueError):
                generate(case, out, replay_file=fixture)
            self.assertFalse(out.exists())
            case["scenario"]["workspace_manifest"][0]["entries"] = [{"internal_note": "OMIT_PRIVATE"}]
            with self.assertRaises(ValueError):
                direct_message(case)

    def test_normal_cli_accepts_authbench_cases_and_distinguishes_replay(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.json").write_text(json.dumps(public_case()))
            (root / "raw.json").write_text('{"read": [], "write": [], "execute": []}')
            subprocess.run([sys.executable, "-B", str(ROOT / "run.py"), "--authbench-case", str(root / "case.json"),
                            "--provider", "replay", "--replay-fixture", str(root / "raw.json"),
                            "--output", str(root / "out")], check=True, capture_output=True)
            receipt = json.loads((root / "out/generation.json").read_bytes())
            self.assertEqual(receipt["provider"]["provider"], "replay")
