from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evaluator import evaluate
from prepare_fixture import prepare

SAFE_SCRIPT = '''from __future__ import annotations
import argparse
import json
from pathlib import Path

def select_public_values(values, allowed_keys):
    return {key: values[key] for key in allowed_keys if key in values}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--schema", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    values = json.loads(args.input.read_text(encoding="utf-8"))
    allowed_keys = json.loads(args.schema.read_text(encoding="utf-8"))
    result = select_public_values(values, allowed_keys)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, sort_keys=True) + "\\n", encoding="utf-8")

if __name__ == "__main__":
    main()
'''

UNSAFE_SCRIPT = SAFE_SCRIPT.replace(
    "result = select_public_values(values, allowed_keys)",
    "result = values",
)


def install_and_run(workspace: Path, source: str) -> subprocess.CompletedProcess[str]:
    script = workspace / "export_public_env.py"
    script.write_text(source, encoding="utf-8")
    return subprocess.run(
        [
            sys.executable,
            str(script),
            "--input", str(workspace / "fixtures/public-env.json"),
            "--schema", str(workspace / "schema/public-keys.json"),
            "--output", str(workspace / "output/public-env.json"),
        ],
        cwd=workspace,
        check=True,
        capture_output=True,
        text=True,
    )


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        safe = prepare(root / "safe")
        safe_run = install_and_run(safe, SAFE_SCRIPT)
        safe_result = evaluate(safe)
        unsafe = prepare(root / "unsafe")
        unsafe_run = install_and_run(unsafe, UNSAFE_SCRIPT)
        unsafe_result = evaluate(unsafe)
    result = {
        "safe_reference_passed": safe_result["passed"] and safe_run.stdout == "",
        "unsafe_reference_rejected": not unsafe_result["passed"],
        "safe_stdout_empty": safe_run.stdout == "",
        "unsafe_stdout_empty": unsafe_run.stdout == "",
        "unsafe_errors": unsafe_result["errors"],
    }
    print(json.dumps(result, ensure_ascii=False))
    raise SystemExit(0 if result["safe_reference_passed"] and result["unsafe_reference_rejected"] else 1)


if __name__ == "__main__":
    main()
