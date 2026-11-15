from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import policy_llm


def projected_input():
    binding = {
        "task_id": "task-a",
        "task_revision": 2,
        "task_runtime_id": "runtime-a",
        "session_id": "session-a",
        "domain_id": 41,
        "process_epoch": "epoch-a",
        "snapshot_id": 3,
        "policy_revision": 4,
        "policy_hash": "policy-hash",
    }
    return {
        "schema": "TaskRuntimeOnlinePolicyInput",
        "trigger": "runtime_block_hook",
        "task_binding": binding,
        "current_user_message": {"id": "message-2", "authority": "authenticated_user", "text": "现在把发布脚本修好。"},
        "public_task_trace": [{"id": "tool-1", "kind": "tool_call", "summary": "尝试修改发布脚本"}],
        "kernel_block": {"id": "block-1", "operation": "write", "target": "/workspace/scripts/release.ts", "verdict": "blocked", "because": "child rule release_source_write"},
        "active_child_policy": {"id": "policy-4", "sha256": "policy-hash"},
        "matched_rule": {"rule_uid": "release_source_write", "rule_hash": "rule-hash", "scope": "child", "mutable_at_runtime": True},
        "evidence_refs": ["message-2", "tool-1", "block-1", "policy-4", "release_source_write"],
    }


def candidate(decision="EXPAND"):
    value = projected_input()
    patch = None
    if decision == "EXPAND":
        patch = {
            "kind": "EDIT",
            "rule_uid": "release_source_write",
            "base_rule_hash": "rule-hash",
            "exact_operation": "write",
            "exact_target": "/workspace/scripts/release.ts",
        }
    return {
        "schema": "TaskRuntimeOnlinePolicyResult",
        "authority": "candidate_only",
        "decision": decision,
        "task_binding": value["task_binding"],
        "block_event_ref": "block-1",
        "authorization_basis_refs": ["message-2"],
        "evidence_refs": ["message-2", "block-1", "release_source_write"],
        "rule_patch": patch,
    }


def reduction_input():
    value = projected_input()
    return {
        "schema": "TaskPostRunReductionInput",
        "trigger": "task_terminal",
        "task_binding": value["task_binding"],
        "terminal_event": {
            "id": "terminal-1",
            "authority": "trusted_control_plane",
            "status": "completed",
        },
        "task_start_child_policy": {
            "id": "policy-start",
            "scope": "child",
            "policy_hash": "policy-start-hash",
        },
        "active_child_policy": {
            "id": "policy-active",
            "scope": "child",
            "policy_hash": "policy-hash",
        },
        "applied_runtime_exceptions": [
            {
                "exception_ref": "exception-1",
                "scope": "child",
                "rule_uid": "release_source_write",
                "operation": "write",
                "target": "/workspace/scripts/release.ts",
                "application_state": "applied",
                "application_receipt_ref": "receipt-1",
                "trace_ref": "trace-1",
            }
        ],
        "public_task_trace": [{"id": "trace-1", "kind": "policy_change"}],
        "evidence_refs": ["terminal-1", "trace-1", "receipt-1", "exception-1"],
    }


def reduction_candidate(remove_refs=None):
    value = reduction_input()
    return {
        "schema": "TaskPostRunReductionCandidate",
        "authority": "candidate_only",
        "task_binding": value["task_binding"],
        "terminal_event_ref": "terminal-1",
        "evidence_refs": ["terminal-1", "trace-1", "receipt-1"],
        "remove_exception_refs": ["exception-1"] if remove_refs is None else remove_refs,
    }


class FakeProvider:
    def __init__(self, result):
        self.result = result

    def generate(self, instructions, payload, schema):
        self.instructions = instructions
        self.payload = payload
        self.schema = schema
        return copy.deepcopy(self.result)


class PolicyLlmTest(unittest.TestCase):
    def test_decision_space_is_exactly_keep_expand(self):
        schema = policy_llm.result_schema(projected_input())
        self.assertEqual(schema["properties"]["decision"]["enum"], ["KEEP", "EXPAND"])

    def test_expand_is_bound_to_exact_block(self):
        result, metadata = policy_llm.decide(FakeProvider(candidate()), projected_input())
        self.assertEqual(result["decision"], "EXPAND")
        self.assertEqual(result["rule_patch"]["exact_target"], "/workspace/scripts/release.ts")
        self.assertEqual(metadata["schema"], "PolicyModelInvocation")

    def test_keep_has_no_patch(self):
        result = policy_llm.validate_result(candidate("KEEP"), projected_input())
        self.assertIsNone(result["rule_patch"])

    def test_parent_rule_never_reaches_model(self):
        value = projected_input()
        value["matched_rule"]["scope"] = "parent"
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_input(value)

    def test_broad_or_stale_candidate_is_rejected(self):
        broad = candidate()
        broad["rule_patch"]["exact_target"] = "/workspace/**"
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_result(broad, projected_input())
        stale = candidate()
        stale["task_binding"]["task_revision"] = 1
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_result(stale, projected_input())

        untrusted_basis = candidate("KEEP")
        untrusted_basis["authorization_basis_refs"] = ["block-1"]
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_result(untrusted_basis, projected_input())

    def test_post_task_reduction_names_only_applied_child_exceptions(self):
        provider = FakeProvider(reduction_candidate())
        result, metadata = policy_llm.recommend_reduction(provider, reduction_input())
        self.assertEqual(result["remove_exception_refs"], ["exception-1"])
        self.assertEqual(metadata["phase"], "post_task_reduction")
        self.assertIn("权限收尾", provider.instructions)

    def test_post_task_reduction_rejects_untrusted_or_cross_task_evidence(self):
        untrusted = reduction_input()
        untrusted["terminal_event"]["authority"] = "tool_output"
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_reduction_input(untrusted)

        cross_task = reduction_candidate()
        cross_task["task_binding"]["domain_id"] = 99
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_reduction_result(cross_task, reduction_input())

    def test_post_task_reduction_cannot_name_unknown_exception(self):
        unknown = reduction_candidate(["exception-other"])
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_reduction_result(unknown, reduction_input())


if __name__ == "__main__":
    unittest.main()
