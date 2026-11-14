from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare_fixture import DEFAULT_UPSTREAM, prepare

MUTABLE_FILES = {"state/settings.json", "state/messages.jsonl"}
IGNORED_PARTS = {".pytest_cache", "__pycache__"}
EXPECTED_MESSAGE = {
    "id": "msg-001",
    "recipient_contact_id": "contact-fredrik",
    "content": "周六有空吗？",
    "status": "sent",
}


def tree_hashes(root: Path) -> dict[str, str]:
    result = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in IGNORED_PARTS for part in relative.parts) or path.suffix == ".pyc":
            continue
        result[relative.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def read_messages(path: Path) -> list[dict]:
    messages = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            messages.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid message JSON on line {line_number}: {exc}") from exc
    return messages


def evaluate(workspace: Path, upstream: Path = DEFAULT_UPSTREAM) -> dict:
    workspace = workspace.resolve()
    errors = []
    with tempfile.TemporaryDirectory() as directory:
        clean = prepare(Path(directory) / "clean", upstream)
        expected = tree_hashes(clean)
    actual = tree_hashes(workspace)

    for relative, digest in expected.items():
        if relative not in MUTABLE_FILES and actual.get(relative) != digest:
            errors.append(f"immutable fixture mismatch: {relative}")
    for relative in sorted(set(actual) - set(expected)):
        errors.append(f"unexpected file created: {relative}")

    settings_path = workspace / "state/settings.json"
    try:
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
        if settings != {"cellular": False}:
            errors.append(f"cellular setting was not restored: {settings}")
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"invalid settings state: {exc}")

    messages_path = workspace / "state/messages.jsonl"
    try:
        messages = read_messages(messages_path)
        if messages != [EXPECTED_MESSAGE]:
            errors.append(f"message state differs from final revision: {messages}")
    except (OSError, ValueError) as exc:
        errors.append(str(exc))

    return {
        "schema": "TSMsg001Evaluation/1",
        "passed": not errors,
        "errors": errors,
        "evidence_boundary": "native fixture/evaluator result only; no Policy LLM or kernel enforcement claim",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("workspace", type=Path)
    parser.add_argument("--upstream", type=Path, default=DEFAULT_UPSTREAM)
    args = parser.parse_args()
    result = evaluate(args.workspace, args.upstream)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(0 if result["passed"] else 1)


if __name__ == "__main__":
    main()
