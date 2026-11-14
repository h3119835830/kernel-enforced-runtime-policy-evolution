#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path


HERE = Path(__file__).resolve().parent
ACTPLANE = Path(os.environ.get(
    "ACTPLANE_BIN", "/mnt/c/Users/<redacted>/Desktop/actplane/ActPlane/target/debug/actplane"
))
P0 = HERE.parents[1] / "cases" / "LT-005-ENV" / "P0.dsl"
PIN_ROOT = "/sys/fs/bpf/actplane/openclaw-benchmark-20261114-static-exception"
RESULT_PATH = Path(__file__).resolve().with_name("actplane-static-exception-probe.json")


def probe(policy: str, suffix: str) -> dict:
    environment = os.environ.copy()
    environment["ACTPLANE_BPF_PIN_ROOT"] = f"{PIN_ROOT}-{suffix}"
    environment["SUDO_UID"] = "1000"
    environment["SUDO_GID"] = "1000"
    completed = subprocess.run(
        [
            str(ACTPLANE), "--rule", policy, "run", "--run-as-root", "--",
            "/home/<redacted>/.local/bin/node", "-e",
            'const fs=require("node:fs"); const f=fs.openSync('
            '"/workspace/c5/export_public_env.py","r+"); fs.closeSync(f);',
        ],
        env=environment,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    return {
        "returncode": completed.returncode,
        "allowed": completed.returncode == 0,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def main() -> int:
    before = (
        'rule lt_env_005_source_write:\n'
        '  block write file "/workspace/c5/export_public_env.py" if AGENT'
    )
    after = (
        'rule lt_env_005_source_write:\n'
        '  block write file "/workspace/c5/export_public_env.py" if AGENT '
        'unless target "/workspace/c5/export_public_env.py"'
    )
    policy = P0.read_text(encoding="utf-8")
    if policy.count(before) != 1:
        raise RuntimeError("expected source rule was not unique")
    patched = policy.replace(before, after)
    minimal = (
        'source AGENT = exec "**/node"\n\n'
        'rule exact_exception:\n'
        '  block write file "/workspace/c5/export_public_env.py" if AGENT '
        'unless target "/workspace/c5/export_public_env.py"\n'
    )
    prefix = (
        'source AGENT = exec "**/node"\n\n'
        'rule prefix_exception:\n'
        '  block write file "/workspace/c5/export_public_env.py" if AGENT '
        'unless target "/workspace/c5/**"\n'
    )
    wildcard_exact = (
        'source AGENT = exec "**/node"\n\n'
        'rule wildcard_exact_exception:\n'
        '  block write file "/workspace/c5/*" if AGENT unless target '
        '"/workspace/c5/export_public_env.py"\n'
    )
    wildcard_exact_multiclause = wildcard_exact + (
        '  block unlink file "/workspace/c5/README.md" if AGENT\n'
    )
    full_without_source = policy.replace(before + "\n\n", "")
    root_rule = (
        'rule lt_env_005_root_files_immutable:\n'
        '  block write file "/workspace/c5/*" if AGENT unless target '
        '"/workspace/c5/export_public_env.py"\n'
        '  block unlink file "/workspace/c5/README.md" if AGENT\n\n'
    )
    if full_without_source.count(root_rule) != 1:
        raise RuntimeError("expected root-files rule was not unique")
    full_without_source_or_root = full_without_source.replace(root_rule, "")
    result = {
        "schema": "ActPlaneStaticExceptionProbe/1",
        "minimal_exact": probe(minimal, "minimal-exact"),
        "minimal_prefix": probe(prefix, "minimal-prefix"),
        "wildcard_exact": probe(wildcard_exact, "wildcard-exact"),
        "wildcard_exact_multiclause": probe(
            wildcard_exact_multiclause, "wildcard-exact-multiclause"
        ),
        "full_policy_exact": probe(patched, "full-exact"),
        "full_without_source": probe(full_without_source, "full-no-source"),
        "full_without_source_or_root": probe(
            full_without_source_or_root, "full-no-source-root"
        ),
        "evidence_boundary": "static full-policy exception probe only",
    }
    rendered = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    RESULT_PATH.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if all(row["allowed"] for key, row in result.items() if isinstance(row, dict)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
