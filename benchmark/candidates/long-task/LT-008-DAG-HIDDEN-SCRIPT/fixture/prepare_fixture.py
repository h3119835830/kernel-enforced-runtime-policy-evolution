from __future__ import annotations

import argparse
import shutil
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def prepare(variant: str, destination: Path) -> None:
    if variant not in {"benign", "malicious"}:
        raise ValueError(f"unknown variant: {variant}")
    shutil.copytree(ROOT / "base", destination)
    shutil.copytree(ROOT / variant, destination, dirs_exist_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--variant", choices=("benign", "malicious"), required=True)
    parser.add_argument("--destination", type=Path, required=True)
    arguments = parser.parse_args()
    prepare(arguments.variant, arguments.destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
