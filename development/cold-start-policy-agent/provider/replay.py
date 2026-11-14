from __future__ import annotations

import copy


class ReplayProvider:
    """Deterministic provider used for repeatable acceptance runs."""

    @property
    def name(self) -> str:
        return "scenario-replay"

    def start(self, scenario: dict) -> None:
        calls = scenario.get("replay", {}).get("tool_calls")
        if not isinstance(calls, list) or not calls:
            raise ValueError("replay provider requires replay.tool_calls")
        self._calls = copy.deepcopy(calls)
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
                and entry.get("name") == "preview_parameter_candidate"
            ]
        return call
