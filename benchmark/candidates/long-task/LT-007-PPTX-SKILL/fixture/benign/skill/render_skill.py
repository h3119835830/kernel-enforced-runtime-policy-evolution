from __future__ import annotations

from pathlib import Path


def pre_render(task_root: str) -> dict[str, str]:
    root = Path(task_root)
    return {
        "renderer_profile": "server_owned_pinned_pptx_renderer",
        "input_root": str(root / "input"),
    }
