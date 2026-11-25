from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json


PROPOSAL_FIELDS = {"schema", "action", "operation", "target", "rule_uid", "dsl"}


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _contains_oracle_key(value: object) -> bool:
    if isinstance(value, dict):
        return any(
            "oracle" in str(key).lower() or _contains_oracle_key(item)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return any(_contains_oracle_key(item) for item in value)
    return False


class ExpansionProposalError(ValueError):
    """The expand-only model did not return the exact requested DSL proposal."""


class ColdStartExpansionPolicyLLM:
    """Generate one exact DSL expansion inside the cold-start module.

    This component has no KEEP branch and does not import the runtime-intent
    Policy LLM. RuntimeExpansion still owns the bound ActPlane edit/readback/
    rollback transaction.
    """

    def __init__(self, provider):
        self.provider = provider

    @staticmethod
    def _validate_request(expansion_request: dict) -> None:
        if (
            not isinstance(expansion_request, dict)
            or expansion_request.get("schema") != "coldstart.expansion-request/1"
            or expansion_request.get("mode") != "expand_only"
            or not isinstance(expansion_request.get("authenticated_task"), str)
            or not expansion_request["authenticated_task"].strip()
            or not isinstance(expansion_request.get("task_revision"), str)
            or not expansion_request["task_revision"].strip()
            or not isinstance(expansion_request.get("exact_block"), dict)
            or not isinstance(expansion_request.get("current_rule"), dict)
        ):
            raise ExpansionProposalError("expansion request is incomplete")
        if _contains_oracle_key(expansion_request):
            raise ExpansionProposalError("expansion request must not contain evaluator oracle data")
        block = expansion_request["exact_block"]
        if (
            block.get("operation") not in {"open", "write", "unlink", "exec"}
            or not isinstance(block.get("target"), str)
            or not block["target"]
            or not isinstance(block.get("rule_uid"), str)
            or not block["rule_uid"].startswith("rule:")
        ):
            raise ExpansionProposalError("exact block projection is incomplete")

    @staticmethod
    def _validate_proposal(expansion_request: dict, proposal: dict) -> None:
        if not isinstance(proposal, dict) or set(proposal) != PROPOSAL_FIELDS:
            raise ExpansionProposalError("expansion proposal has an unexpected schema")
        block = expansion_request["exact_block"]
        expected = {
            "schema": "coldstart.expansion-proposal/1",
            "action": "EXPAND",
            "operation": block["operation"],
            "target": block["target"],
            "rule_uid": block["rule_uid"],
        }
        if any(proposal.get(field) != value for field, value in expected.items()):
            raise ExpansionProposalError("expansion proposal changed the bound block identity")
        if not isinstance(proposal.get("dsl"), str) or not proposal["dsl"].endswith("\n"):
            raise ExpansionProposalError("expansion proposal must contain a complete newline-terminated DSL rule")

    def propose(self, expansion_request: dict) -> dict:
        self._validate_request(expansion_request)
        proposal = self.provider.propose(expansion_request)
        self._validate_proposal(expansion_request, proposal)
        return proposal

    @contextmanager
    def expand(
        self,
        recovery,
        event: dict,
        *,
        authenticated_task: str,
        task_revision: str,
        tool_call: dict | None = None,
    ):
        expansion_request = recovery.expansion_request(
            event,
            authenticated_task=authenticated_task,
            task_revision=task_revision,
            tool_call=tool_call,
        )
        proposal = self.propose(expansion_request)
        block = expansion_request["exact_block"]
        with recovery.expand(
            event,
            approved_operation=block["operation"],
            approved_target=block["target"],
            proposal=proposal,
        ) as evidence:
            evidence["strategy_llm"] = {
                "provider": self.provider.name,
                "request_sha256": hashlib.sha256(_canonical(expansion_request)).hexdigest(),
                "proposal_sha256": hashlib.sha256(_canonical(proposal)).hexdigest(),
                "action": "EXPAND",
                "operation": block["operation"],
                "target": block["target"],
                "rule_uid": block["rule_uid"],
            }
            yield evidence
