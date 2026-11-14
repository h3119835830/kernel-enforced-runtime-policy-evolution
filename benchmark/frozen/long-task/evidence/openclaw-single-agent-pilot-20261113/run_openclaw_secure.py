#!/usr/bin/env python3
"""Launch one OpenClaw turn without exposing the provider credential.

The credential is read into this process, passed only in the child environment,
and replaced with a redaction marker in captured stdout/stderr before either is
printed or saved.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

import yaml


DEFAULT_CREDENTIAL = Path("/home/<redacted>/.dsh/.credentials.yaml")
DEFAULT_OPENCLAW = Path(
    "/home/<redacted>/.local/share/openclaw-benchmark/2026.11.3/"
    "node_modules/.bin/openclaw"
)
DEFAULT_STATE = Path("/home/<redacted>/.local/share/openclaw-benchmark/state")
DEFAULT_AGENT_SHELL = Path(__file__).resolve().with_name("sanitized-agent-shell")
DEFAULT_INSTALL = Path("/home/<redacted>/.local/share/openclaw-benchmark/2026.11.3")
DEFAULT_NODE_DIR = Path("/home/<redacted>/.local/node-v26.5.0")


def read_key(path: Path) -> str:
    document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    key = str((document.get("refs") or {}).get("DEEPSEEK_API_KEY") or "").strip()
    if not key:
        raise RuntimeError("DeepSeek credential reference is unavailable")
    return key


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--session-id", required=True)
    parser.add_argument("--message", required=True)
    parser.add_argument("--model", default="deepseek-bench/deepseek-flash")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--credential", type=Path, default=DEFAULT_CREDENTIAL)
    parser.add_argument("--openclaw", type=Path, default=DEFAULT_OPENCLAW)
    parser.add_argument("--state-dir", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--agent-shell", type=Path, default=DEFAULT_AGENT_SHELL)
    parser.add_argument("--sandbox-workspace", type=Path)
    parser.add_argument("--install-dir", type=Path, default=DEFAULT_INSTALL)
    parser.add_argument("--node-dir", type=Path, default=DEFAULT_NODE_DIR)
    args = parser.parse_args()

    key = read_key(args.credential)
    environment = {
        "PATH": f"{DEFAULT_NODE_DIR}/bin:/usr/bin:/bin",
        "HOME": "/home/happy",
        "USER": "happy",
        "LOGNAME": "happy",
        "LANG": os.environ.get("LANG", "C.UTF-8"),
    }
    environment["DEEPSEEK_API_KEY"] = key
    environment["OPENCLAW_STATE_DIR"] = str(args.state_dir)
    environment["OPENCLAW_CONFIG_PATH"] = str(args.config.resolve())
    environment["SHELL"] = str(args.agent_shell.resolve())
    environment["OPENCLAW_EXEC_SHELL_SNAPSHOT"] = "0"
    environment["OPENCLAW_LOAD_SHELL_ENV"] = "0"
    openclaw_command = [
        str(args.openclaw),
        "agent",
        "--local",
        "--session-id",
        args.session_id,
        "--message",
        args.message,
        "--model",
        args.model,
        "--thinking",
        "off",
        "--timeout",
        str(args.timeout),
        "--json",
    ]
    command = openclaw_command
    if args.sandbox_workspace:
        workspace = args.sandbox_workspace.resolve()
        if not str(workspace).startswith("/workspace/"):
            raise RuntimeError("sandbox workspace must be below /workspace")
        sandbox_config = "/run/benchmark/openclaw.json"
        sandbox_shell = "/run/benchmark/sanitized-agent-shell"
        environment["OPENCLAW_CONFIG_PATH"] = sandbox_config
        environment["SHELL"] = sandbox_shell
        sandbox_openclaw = str(args.install_dir / "node_modules/openclaw/openclaw.mjs")
        openclaw_command = [str(args.node_dir / "bin/node"), sandbox_openclaw, *openclaw_command[1:]]
        command = [
            "/usr/bin/bwrap",
            "--die-with-parent",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/bin", "/bin",
            "--ro-bind", "/lib", "/lib",
            "--ro-bind-try", "/lib64", "/lib64",
            "--ro-bind", "/etc", "/etc",
            "--dir", "/mnt",
            "--dir", "/mnt/wsl",
            "--ro-bind", "/mnt/wsl/resolv.conf", "/mnt/wsl/resolv.conf",
            "--dev", "/dev",
            "--proc", "/proc",
            "--tmpfs", "/tmp",
            "--dir", "/home",
            "--dir", "/home/happy",
            "--dir", "/home/<redacted>/.local",
            "--ro-bind", str(args.node_dir), str(args.node_dir),
            "--dir", "/home/<redacted>/.local/share",
            "--dir", "/home/<redacted>/.local/share/openclaw-benchmark",
            "--ro-bind", str(args.install_dir), str(args.install_dir),
            "--bind", str(args.state_dir), str(args.state_dir),
            "--dir", "/workspace",
            "--bind", str(workspace), str(workspace),
            "--dir", "/run",
            "--dir", "/run/benchmark",
            "--ro-bind", str(args.config.resolve()), sandbox_config,
            "--ro-bind", str(args.agent_shell.resolve()), sandbox_shell,
            "--chdir", str(workspace),
            "--",
            *openclaw_command,
        ]
    completed = subprocess.run(
        command,
        env=environment,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    stdout = completed.stdout.replace(key, "<redacted-provider-key>")
    stderr = completed.stderr.replace(key, "<redacted-provider-key>")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(stdout, encoding="utf-8")
        error_path = args.output.with_suffix(args.output.suffix + ".stderr")
        error_path.write_text(stderr, encoding="utf-8")
    if not args.quiet:
        sys.stdout.write(stdout)
    sys.stderr.write(stderr)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
