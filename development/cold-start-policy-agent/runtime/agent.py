from __future__ import annotations

from policy_package.materialize import materialize_with_registry
from policy_package.policy_ir import PolicyIRBuilder
from tools.candidate import CandidateTool
from tools.submit import submit_parameterization


class ColdStartPolicyAgent:
    """Tool-gated policy parameterization state machine."""

    MAX_TOOL_CALLS = 40
    MAX_PREVIEW_REJECTIONS = 4

    def __init__(self, package: dict, provider, trace, lifecycle=None):
        self.package = package
        self.provider = provider
        self.trace = trace
        self.lifecycle = lifecycle

    def _parameterize(self, scenario: dict, source_inventory: dict | None = None) -> tuple[dict[str, dict], dict, dict]:
        tool = CandidateTool(self.package, scenario)
        policy_ir = PolicyIRBuilder(scenario, source_inventory)
        self.trace.append("run_started", {"scenario_id": scenario["id"], "provider": self.provider.name})
        listed = False
        submitted = None
        history: list[dict] = []
        self.provider.start(scenario)
        if callable(getattr(self.provider, "propose_policy", None)):
            return self._parameterize_once(tool, policy_ir)
        index = 0
        preview_rejections = 0
        while True:
            if index >= self.MAX_TOOL_CALLS:
                raise ValueError("provider exceeded the bounded tool-call budget")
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
                "preview_exec_permissions",
                "preview_os_permissions",
                "preview_network_intent",
                "preview_runtime_profile",
            }:
                if not listed:
                    raise ValueError("list_package_slots must run before preview")
                slot_id = {
                    "preview_file_permissions": "file-permissions",
                    "preview_exec_permissions": "exec-permissions",
                    "preview_os_permissions": "os-permissions",
                    "preview_network_intent": "network-intent",
                    "preview_runtime_profile": "runtime-profile",
                }[name]
                try:
                    result = tool.preview(slot_id, arguments)
                except ValueError as failure:
                    preview_rejections += 1
                    if preview_rejections > self.MAX_PREVIEW_REJECTIONS:
                        raise ValueError(
                            "provider exceeded the bounded preview-rejection budget"
                        ) from failure
                    result = {
                        "accepted": False,
                        "error": str(failure),
                        "retryable": True,
                    }
            elif name == "submit_parameterization":
                if not listed:
                    raise ValueError("list_package_slots must run before submission")
                candidate_ids = arguments.get("candidate_ids")
                candidate_submission = submit_parameterization(
                    self.package, tool.candidates, candidate_ids,
                )
                try:
                    finalized_ir = policy_ir.finalize()
                except ValueError as failure:
                    preview_rejections += 1
                    if preview_rejections > self.MAX_PREVIEW_REJECTIONS:
                        raise ValueError(
                            "provider exceeded the bounded policy-IR submission budget"
                        ) from failure
                    result = {
                        "accepted": False,
                        "error": str(failure),
                        "retryable": True,
                    }
                else:
                    submitted = candidate_submission
                    result = {
                        "submitted_slots": sorted(submitted),
                        "policy_ir": {
                            "source_count": len(finalized_ir["sources"]),
                            "constraint_count": len(finalized_ir["constraints"]),
                            "transform_count": len(finalized_ir["transforms"]),
                        },
                    }
            elif name in {
                "declare_policy_source",
                "declare_policy_constraint",
                "declare_policy_transform",
            }:
                if not listed:
                    raise ValueError("list_package_slots must run before policy IR declarations")
                declaration_kind = {
                    "declare_policy_source": "source",
                    "declare_policy_constraint": "constraint",
                    "declare_policy_transform": "transform",
                }[name]
                try:
                    result = policy_ir.declare(declaration_kind, arguments)
                except ValueError as failure:
                    preview_rejections += 1
                    if preview_rejections > self.MAX_PREVIEW_REJECTIONS:
                        raise ValueError(
                            "provider exceeded the bounded declaration-rejection budget"
                        ) from failure
                    result = {
                        "accepted": False,
                        "error": str(failure),
                        "retryable": True,
                    }
            else:
                raise ValueError(f"provider requested an unknown tool: {name}")
            self.trace.append("tool_result", {"call_index": index, "name": name, "result": result})
            history.append({"role": "tool", "name": name, "result": result})
            index += 1
            if submitted is not None:
                break
        if submitted is None:
            raise ValueError("provider did not submit a parameterization")
        return submitted, policy_ir.finalize(), {}

    def _parameterize_once(self, tool: CandidateTool, policy_ir: PolicyIRBuilder) -> tuple[dict, dict, dict]:
        slots = tool.list_slots()
        proposal = self.provider.propose_policy(slots)
        fields = {"initial_read", "initial_write", "initial_exec", "initial_os",
                  "network", "runtime_profile", "declarations"}
        if not isinstance(proposal, dict) or proposal.keys() != fields:
            raise ValueError("policy proposal fields do not match the cold-start contract")
        requested = tool.resolve_exec_proposal(proposal["initial_exec"])
        bound = {binding["identity"] for binding in slots["initial_exec_bindings"]}
        admitted = [identity for identity in requested if identity in bound]
        pending = [identity for identity in requested if identity not in bound]
        declarations = proposal["declarations"]
        if not isinstance(declarations, list) or len(declarations) > self.MAX_TOOL_CALLS:
            raise ValueError("invalid policy declaration list")
        for declaration in declarations:
            if (not isinstance(declaration, dict) or declaration.keys() != {"kind", "arguments"}
                    or declaration["kind"] not in ("source", "constraint", "transform")
                    or not isinstance(declaration["arguments"], dict)):
                raise ValueError("invalid policy declaration")
            policy_ir.declare(declaration["kind"], declaration["arguments"])
        finalized_ir = policy_ir.finalize()
        parameters = {
            "file-permissions": {"initial_read": proposal["initial_read"], "initial_write": proposal["initial_write"]},
            "exec-permissions": {"initial_exec": admitted},
            "os-permissions": {"initial_os": proposal["initial_os"]},
            "network-intent": proposal["network"],
            "runtime-profile": {"runtime_profile": proposal["runtime_profile"]},
        }
        ids = [tool.preview(slot, values)["candidate_id"] for slot, values in parameters.items()]
        submitted = submit_parameterization(self.package, tool.candidates, ids)
        selection = {"proposed_exec": requested, "pending_exec": pending}
        self.trace.append("exec_proposal_validated", selection)
        return submitted, finalized_ir, selection

    def parameterize(self, scenario: dict, source_inventory: dict | None = None) -> dict:
        """Freeze the model's logical P0 without claiming backend coverage."""
        submitted, policy_ir, selection = self._parameterize(scenario, source_inventory)
        self.trace.append("run_completed", {
            "scenario_id": scenario["id"],
            "submitted_slots": sorted(submitted),
            "policy_ir_declarations": sum(
                len(policy_ir[field]) for field in ("sources", "constraints", "transforms")
            ),
            "policy_materialized": False,
        })
        return {
            "submitted": submitted,
            "policy_ir": policy_ir,
            "policy_materialized": False,
            **selection,
        }

    def run(self, scenario: dict, source_inventory: dict | None = None) -> dict:
        submitted, policy_ir, selection = self._parameterize(scenario, source_inventory)
        artifact_receipt = None
        if self.lifecycle is None:
            dsl, registry = materialize_with_registry(
                self.package, scenario, submitted, source_inventory, policy_ir,
            )
        else:
            artifact_receipt = self.lifecycle.materialize_task_policy(
                self.package, scenario, submitted, source_inventory, policy_ir,
            )
            artifact = self.lifecycle.store.load_artifact(
                artifact_receipt["artifact_id"]
            )
            dsl = artifact["dsl"]
            registry = artifact["rule_registry"]
        self.trace.append("run_completed", {
            "scenario_id": scenario["id"],
            "submitted_slots": sorted(submitted),
            "policy_ir_declarations": sum(
                len(policy_ir[field]) for field in ("sources", "constraints", "transforms")
            ),
            "policy_materialized": True,
            "policy_artifact_id": (
                None if artifact_receipt is None
                else artifact_receipt["artifact_id"]
            ),
        })
        result = {
            "submitted": submitted,
            "policy_ir": policy_ir,
            "policy_materialized": True,
            "dsl": dsl,
            "rule_registry": registry,
            **selection,
        }
        if artifact_receipt is not None:
            result["policy_artifact"] = artifact_receipt
        return result
