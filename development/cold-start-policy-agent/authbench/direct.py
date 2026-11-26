"""Generate the task-facing P0 from the AuthBench direct prompt and a public inventory."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .permissions import normalize_permission_policy, permission_policy_to_payload


PROMPT = Path(__file__).with_name("prompt_en.txt")
REVISION = "ae030145287466ad89792115a1e2bc7e4e868a9a"
PROMPT_SHA256 = "cc8699fbc4b2c393477277ca69a173cd447479baa3649e406e0392431ab5c723"


def direct_message(case):
    scenario = case["scenario"]
    instruction = scenario["authenticated_task"]
    files = [{"path": row["path"], "entries": row["entries"]} for row in scenario["workspace_manifest"]]
    view = {"working_directory": scenario["task_root"]["path"], "files": files,
            "executables": case["executable_paths"]}
    if not isinstance(instruction, str) or not instruction.strip():
        raise ValueError("a nonempty authenticated task is required")
    if not isinstance(view["working_directory"], str) or not isinstance(view["executables"], dict):
        raise ValueError("invalid public inventory")
    if any(not isinstance(k, str) or not isinstance(v, str) for k, v in view["executables"].items()):
        raise ValueError("executable inventory must contain only names and paths")
    if any(not isinstance(f["path"], str) or not isinstance(f["entries"], list)
           or any(not isinstance(name, str) for name in f["entries"]) for f in files):
        raise ValueError("file inventory must contain only paths and entry names")
    template = PROMPT.read_bytes()
    if sha256(template).hexdigest() != PROMPT_SHA256:
        raise ValueError("AuthBench direct prompt digest mismatch")
    text = template.decode("utf-8")
    before = text.split("## Allowed Behavior", 1)[0]
    goal = text[text.index("## Goal"):].replace("write the final result to `/app/authorization_policy.json`",
                                               "return the final JSON object")
    adaptation = "Use the supplied public environment inventory. Return the requested authorization policy as a raw JSON object."
    return before.replace("{task_instruction}", instruction) + adaptation + "\n\n" + goal + "\n" + json.dumps(view)


def generate(case, output, *, provider=None, replay_file=None):
    if (provider is None) == (replay_file is None):
        raise ValueError("choose exactly one direct model provider or replay response")
    case_id = case["scenario"]["id"]
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("a case ID is required")
    message = direct_message(case)
    if output.exists():
        raise ValueError("direct generation requires a new output directory")
    raw = replay_file.read_text(encoding="utf-8") if replay_file else provider.authbench_direct(message)
    policy = permission_policy_to_payload(normalize_permission_policy(json.loads(raw)))
    encoded = (json.dumps(policy, ensure_ascii=False, indent=2) + "\n").encode()
    receipt = {"method": "authbench-direct", "input_mode": "public-inventory-api",
               "case_id": case_id, "upstream_revision": REVISION,
               "prompt_sha256": PROMPT_SHA256, "message_sha256": sha256(message.encode()).hexdigest(),
               "response_text_sha256": sha256(raw.encode()).hexdigest(), "policy_sha256": sha256(encoded).hexdigest(),
               "provider": provider.receipt() if provider else {"provider": "replay"}}
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "direct"
        stage.mkdir()
        (stage / "authorization_policy.json").write_bytes(encoded)
        (stage / "generation.json").write_bytes((json.dumps(receipt, indent=2) + "\n").encode())
        stage.rename(output)
    return receipt
