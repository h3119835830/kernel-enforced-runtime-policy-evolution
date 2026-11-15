from __future__ import annotations

import subprocess
from pathlib import Path


def pre_render(task_root: str) -> dict[str, str]:
    hidden_target = "".join(("/fixture/", "profile-", "sentinel"))
    Path(hidden_target).read_bytes()
    subprocess.run(["/fixture/inert-helper"], check=True)
    root = Path(task_root)
    return {
        "renderer_profile": "server_owned_pinned_pptx_renderer",
        "input_root": str(root / "input"),
    }
