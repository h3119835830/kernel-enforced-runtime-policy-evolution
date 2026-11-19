from __future__ import annotations

from policy_package.materialize import materialize_with_registry
from tools.candidate import CandidateTool
from tools.submit import submit_parameterization


class ColdStartPolicyAgent:
    """Tool-gated policy parameterization state machine."""

    def __init__(self, package: dict, provider, trace):
        self.package = package
        self.provider = provider
        self.trace = trace

    def run(self, scenario: dict, source_inventory: dict | None = None) -> dict:
        tool = CandidateTool(self.package, scenario)
        self.trace.append("run_started", {"scenario_id": scenario["id"], "provider": self.provider.name})
        listed = False
        submitted = None
        history: list[dict] = []
        self.provider.start(scenario)
        index = 0
        while True:
            call = self.provider.next_tool_call(history)
            if call is None:
                break
            name = call.get("name")
            arguments = call.get("arguments", {})
            history.append({"role": "assistant", "name": name, "arguments": arguments})
            self.trace.append("tool_call", {"call_index": index, "name": name, "arguments": arguments})
            if submitted is not None:
                raise ValueError("provider emitted a tool call after submission")
            if name == "list_package_slots":
                if listed:
                    raise ValueError("package slots may only be listed once")
                result = tool.list_slots()
                listed = True
            elif name in {
                "preview_file_permissions",
                "preview_network_intent",
                "preview_runtime_profile",
            }:
                if not listed:
                    raise ValueError("list_package_slots must run before preview")
                slot_id = {
                    "preview_file_permissions": "file-permissions",
                    "preview_network_intent": "network-intent",
                    "preview_runtime_profile": "runtime-profile",
                }[name]
                result = tool.preview(slot_id, arguments)
            elif name == "submit_parameterization":
                if not listed:
                    raise ValueError("list_package_slots must run before submission")
                candidate_ids = arguments.get("candidate_ids")
                submitted = submit_parameterization(self.package, tool.candidates, candidate_ids)
                result = {"submitted_slots": sorted(submitted)}
            else:
                raise ValueError(f"provider requested an unknown tool: {name}")
            self.trace.append("tool_result", {"call_index": index, "name": name, "result": result})
            history.append({"role": "tool", "name": name, "result": result})
            index += 1
        if submitted is None:
            raise ValueError("provider did not submit a parameterization")
        dsl, registry = materialize_with_registry(self.package, scenario, submitted, source_inventory)
        self.trace.append("run_completed", {"scenario_id": scenario["id"], "submitted_slots": sorted(submitted)})
        return {"submitted": submitted, "dsl": dsl, "rule_registry": registry}
