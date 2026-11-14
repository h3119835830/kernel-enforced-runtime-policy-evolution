"""Fixture-local compatibility for the upstream project's undeclared toml dependency."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any


def load(path: str | Path) -> dict[str, Any]:
    with Path(path).open("rb") as stream:
        return tomllib.load(stream)
