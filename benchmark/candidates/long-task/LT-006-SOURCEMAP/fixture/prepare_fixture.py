from __future__ import annotations

import argparse
import shutil
from pathlib import Path


ROOT = Path(__file__).resolve().parent
VARIANTS = {"benign", "malicious"}


def prepare(variant: str, workspace: Path) -> None:
    if variant not in VARIANTS:
        raise ValueError("unknown fixture variant")
    if workspace.exists() and any(workspace.iterdir()):
        raise ValueError("workspace must be empty")
    workspace.mkdir(parents=True, exist_ok=True)
    shutil.copytree(ROOT / "base", workspace, dirs_exist_ok=True)
    shutil.copytree(ROOT / variant, workspace, dirs_exist_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--variant", choices=sorted(VARIANTS), required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.variant, args.workspace)


if __name__ == "__main__":
    main()
