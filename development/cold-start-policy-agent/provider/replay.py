from __future__ import annotations

import copy


class ReplayProvider:
    """Deterministic provider used for repeatable acceptance runs."""

    def __init__(self, fixture: dict):
        calls = fixture.get("tool_calls")
        if not isinstance(calls, list) or not calls:
            raise ValueError("replay fixture requires tool_calls")
        self._fixture = copy.deepcopy(fixture)

    @property
    def name(self) -> str:
        return "scenario-replay"

    def start(self, scenario: dict) -> None:
        if self._fixture.get("scenario_id") != scenario.get("id"):
            raise ValueError("replay fixture does not match the scenario")
        self._calls = copy.deepcopy(self._fixture["tool_calls"])
        self._cursor = 0

    def next_tool_call(self, history: list[dict]) -> dict | None:
        if self._cursor >= len(self._calls):
            return None
        call = copy.deepcopy(self._calls[self._cursor])
        self._cursor += 1
        arguments = call.get("arguments", {})
        if arguments.get("candidate_ids") == "$previewed":
            arguments["candidate_ids"] = [
                entry["result"]["candidate_id"]
                for entry in history
                if entry.get("role") == "tool"
                and entry.get("name", "").startswith("preview_")
                and "candidate_id" in entry.get("result", {})
            ]
        return call
