from __future__ import annotations

from typing import Protocol


class Provider(Protocol):
    @property
    def name(self) -> str: ...

    def start(self, scenario: dict) -> None: ...

    def next_tool_call(self, history: list[dict]) -> dict | None: ...
