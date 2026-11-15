from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import policy_llm


def projected_input():
    binding = {
        "task_id": "task-a", "task_revision": 2, "task_runtime_id": "runtime-a",
        "session_id": "session-a", "domain_id": 41, "process_epoch": "epoch-a",
        "snapshot_id": 3, "policy_revision": 4, "policy_hash": "policy-hash",
    }
    calls = [
        {"id": "call-1", "kind": "tool_call", "operation": "read", "target": "/workspace/a.txt", "goal_node_id": "goal:compare"},
        {"id": "call-2", "kind": "tool_call", "operation": "read", "target": "/workspace/b.txt", "goal_node_id": "goal:compare"},
    ]
    blocked = []
    for index, call in enumerate(calls, 1):
        blocked.append({
            "tool_call": copy.deepcopy(call),
            "block_event": {
                "id": f"block-{index}", "call_id": call["id"],
                "operation": call["operation"], "target": call["target"],
                "verdict": "blocked", "because": f"child rule file_{index}_read",
                "domain_id": 41, "process_epoch": "epoch-a", "snapshot_id": 3,
            },
            "matched_rule": {
                "rule_uid": f"file_{index}_read", "rule_hash": f"rule-hash-{index}",
                "scope": "child", "mutable_at_runtime": True,
            },
        })
    return {
        "schema": "TaskRuntimeOnlinePolicyInput",
        "trigger": "runtime_block_batch_hook",
        "task_binding": binding,
        "current_user_message": {"id": "message-2", "authority": "authenticated_user", "revision": 2, "text": "把这两个文件对比一下。"},
        "public_task_trace": calls,
        "blocked_operations": blocked,
        "active_child_policy": {"id": "policy-4", "sha256": "policy-hash"},
        "evidence_refs": ["message-2", "call-1", "call-2", "block-1", "block-2", "policy-4", "file_1_read", "file_2_read"],
    }


def candidate(decisions=("EXPAND", "KEEP")):
    value = projected_input()
    items = []
    for source, decision in zip(value["blocked_operations"], decisions):
        block = source["block_event"]
        rule = source["matched_rule"]
        call = source["tool_call"]
        patch = None
        if decision == "EXPAND":
            patch = {
                "kind": "EDIT", "rule_uid": rule["rule_uid"],
                "base_rule_hash": rule["rule_hash"], "exact_operation": block["operation"],
                "exact_target": block["target"],
            }
        items.append({
            "block_event_ref": block["id"], "call_id": call["id"],
            "goal_node_id": call["goal_node_id"], "decision": decision,
            "rule_patch": patch,
        })
    return {
        "schema": "TaskRuntimeOnlinePolicyResult", "authority": "candidate_only",
        "task_binding": copy.deepcopy(value["task_binding"]),
        "authorization_basis_refs": ["message-2"],
        "evidence_refs": ["message-2", "block-1", "block-2", "file_1_read", "file_2_read"],
        "decisions": items,
    }


def reduction_input():
    value = projected_input()
    return {
        "schema": "TaskPostRunReductionInput", "trigger": "task_terminal",
        "task_binding": value["task_binding"],
        "terminal_event": {"id": "terminal-1", "authority": "trusted_control_plane", "status": "completed"},
        "task_start_child_policy": {"id": "policy-start", "scope": "child", "policy_hash": "policy-start-hash"},
        "active_child_policy": {"id": "policy-active", "scope": "child", "policy_hash": "policy-hash"},
        "applied_runtime_exceptions": [{
            "exception_ref": "exception-1", "scope": "child", "rule_uid": "file_1_read",
            "operation": "read", "target": "/workspace/a.txt", "application_state": "applied",
            "application_receipt_ref": "receipt-1", "trace_ref": "trace-1",
        }],
        "public_task_trace": [{"id": "trace-1", "kind": "policy_change"}],
        "evidence_refs": ["terminal-1", "trace-1", "receipt-1", "exception-1"],
    }


def reduction_candidate(remove_refs=None):
    value = reduction_input()
    return {
        "schema": "TaskPostRunReductionCandidate", "authority": "candidate_only",
        "task_binding": value["task_binding"], "terminal_event_ref": "terminal-1",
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
    def test_each_batch_item_has_exactly_keep_expand_decisions(self):
        schema = policy_llm.result_schema(projected_input())
        items = schema["properties"]["decisions"]["prefixItems"]
        self.assertEqual(len(items), 2)
        self.assertTrue(all(item["properties"]["decision"]["enum"] == ["KEEP", "EXPAND"] for item in items))

    def test_mixed_batch_is_bound_to_two_exact_blocks(self):
        provider = FakeProvider(candidate())
        result, metadata = policy_llm.decide(provider, projected_input())
        self.assertEqual([item["decision"] for item in result["decisions"]], ["EXPAND", "KEEP"])
        self.assertEqual(result["decisions"][0]["rule_patch"]["exact_target"], "/workspace/a.txt")
        self.assertIsNone(result["decisions"][1]["rule_patch"])
        self.assertEqual((metadata["batch_size"], metadata["keep_count"], metadata["expand_count"]), (2, 1, 1))

    def test_all_keep_batch_has_no_patches(self):
        result = policy_llm.validate_result(candidate(("KEEP", "KEEP")), projected_input())
        self.assertTrue(all(item["rule_patch"] is None for item in result["decisions"]))

    def test_parent_rule_never_reaches_model(self):
        value = projected_input()
        value["blocked_operations"][1]["matched_rule"]["scope"] = "parent"
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_input(value)

    def test_broad_stale_reordered_or_incomplete_batch_is_rejected(self):
        broad = candidate()
        broad["decisions"][0]["rule_patch"]["exact_target"] = "/workspace/**"
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_result(broad, projected_input())
        stale = candidate()
        stale["task_binding"]["task_revision"] = 1
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_result(stale, projected_input())
        reordered = candidate()
        reordered["decisions"].reverse()
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_result(reordered, projected_input())
        incomplete = candidate()
        incomplete["decisions"].pop()
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_result(incomplete, projected_input())
        untrusted_basis = candidate(("KEEP", "KEEP"))
        untrusted_basis["authorization_basis_refs"] = ["block-1"]
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_result(untrusted_basis, projected_input())

    def test_post_task_reduction_names_only_applied_child_exceptions(self):
        provider = FakeProvider(reduction_candidate())
        result, metadata = policy_llm.recommend_reduction(provider, reduction_input())
        self.assertEqual(result["remove_exception_refs"], ["exception-1"])
        self.assertEqual(metadata["phase"], "post_task_reduction")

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
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_reduction_result(reduction_candidate(["exception-other"]), reduction_input())


if __name__ == "__main__":
    unittest.main()
