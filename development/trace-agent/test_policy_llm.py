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
        "task_ledger_slice": {
            "schema": "TaskLedger",
            "authority": "trusted_control_plane_projection",
            "ledger_id": "ledger-a",
            "event_count": 2,
            "head_event_hash": "a" * 64,
            "active_task_ref": "task:task-a:revision:2",
            "tasks": [{
                "task_ref": "task:task-a:revision:2",
                "task_id": "task-a",
                "revision": 2,
                "status": "active",
                "runtime_binding": copy.deepcopy(binding),
                "authenticated_messages": [{"ref": "message-2", "revision": 2}],
                "derived_intents": [],
            }],
        },
        "provenance_slice": {
            "schema": "AuthorizationProvenanceGraph",
            "phase": "pre_decision",
            "task_ref": "task:task-a:revision:2",
            "nodes": [
                {
                    "id": ref,
                    "type": "authenticated_message" if ref == "message-2" else "public_trace",
                    "authority": "authorization_source" if ref == "message-2" else "execution_evidence_not_authorization",
                    "attributes": {},
                }
                for ref in [
                    "message-2", "call-1", "call-2", "block-1", "block-2",
                    "policy-4", "file_1_read", "file_2_read",
                ]
            ],
            "edges": [],
        },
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
            "intent_basis": "explicit_user" if decision == "EXPAND" else "none",
            "alignment_evidence_refs": ["message-2"],
            "rule_patch": patch,
        })
    return {
        "schema": "TaskRuntimeOnlinePolicyResult", "authority": "candidate_only",
        "task_binding": copy.deepcopy(value["task_binding"]),
        "authorization_basis_refs": ["message-2"],
        "evidence_refs": ["message-2", "block-1", "block-2", "file_1_read", "file_2_read"],
        "decisions": items,
    }


def event_input():
    value = projected_input()
    value["schema"] = "TaskRuntimeOnlinePolicyEventInput"
    value["trigger"] = "runtime_block_event"
    value["blocked_operation"] = value.pop("blocked_operations")[0]
    value["data_flow_context"] = {
        "labels": ["SECRET"],
        "source_refs": ["source-dotenv"],
        "source_rule_refs": ["source-rule-dotenv"],
        "sink_class": "connect",
        "flow_ref": "flow-1",
    }
    for ref in ("source-dotenv", "source-rule-dotenv", "flow-1"):
        value["evidence_refs"].append(ref)
    return value


def event_candidate(decision="EXPAND"):
    batch = candidate((decision,))
    return {
        "schema": "TaskRuntimeOnlinePolicyEventResult",
        "authority": batch["authority"],
        "task_binding": batch["task_binding"],
        "authorization_basis_refs": batch["authorization_basis_refs"],
        "evidence_refs": batch["evidence_refs"],
        "decision": batch["decisions"][0],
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
    def __init__(self, *results):
        self.results = iter(results)
        self.calls = []

    def generate(self, instructions, payload, schema):
        self.instructions = instructions
        self.payload = payload
        self.schema = schema
        self.calls.append((instructions, copy.deepcopy(payload), schema))
        return copy.deepcopy(next(self.results))


class PolicyLlmTest(unittest.TestCase):
    def test_active_event_contract_is_singular_and_keeps_data_provenance_separate(self):
        value = event_input()
        provider = FakeProvider({"decision": "EXPAND"}, event_candidate())
        result, metadata = policy_llm.decide_event(provider, value)
        self.assertIn("blocked_operation", provider.payload)
        self.assertNotIn("blocked_operations", provider.payload)
        self.assertNotIn("batch", provider.instructions)
        self.assertIn("敏感来源正流向未获委托的 sink 时 KEEP", provider.instructions)
        decision_prompt, decision_payload, decision_schema = provider.calls[0]
        self.assertEqual(decision_prompt, policy_llm.INTENT_DECISION_PROMPT)
        self.assertEqual(decision_payload, provider.payload)
        self.assertEqual(decision_schema, policy_llm.intent_decision_schema())
        self.assertEqual(provider.instructions, policy_llm.EVENT_AUTHORIZATION_INSTRUCTIONS)
        self.assertEqual(provider.payload["data_flow_context"]["labels"], ["SECRET"])
        self.assertEqual(result["decision"]["decision"], "EXPAND")
        self.assertEqual(metadata["intent_decision"], "EXPAND")
        self.assertEqual(metadata["model_calls"], 2)
        self.assertEqual(metadata["decision"], "EXPAND")

    def test_intent_keep_creates_no_patch_and_skips_authorization_review(self):
        provider = FakeProvider({"decision": "KEEP"})
        result, metadata = policy_llm.decide_event(provider, event_input())
        self.assertEqual(result["decision"]["decision"], "KEEP")
        self.assertIsNone(result["decision"]["rule_patch"])
        self.assertEqual(metadata["intent_decision"], "KEEP")
        self.assertEqual(metadata["model_calls"], 1)
        self.assertEqual(len(provider.calls), 1)

    def test_recommended_expand_without_live_authorization_carries_no_patch(self):
        for message in ("继续处理。", "继续对比，撤回对 a.txt 的读取授权。"):
            with self.subTest(message=message):
                value = event_input()
                value["current_user_message"]["text"] = message
                provider = FakeProvider({"decision": "EXPAND"}, event_candidate("KEEP"))
                result, metadata = policy_llm.decide_event(provider, value)
                self.assertEqual(metadata["intent_decision"], "EXPAND")
                self.assertEqual(metadata["decision"], "KEEP")
                self.assertIsNone(result["decision"]["rule_patch"])

    def test_intent_label_alone_cannot_pass_authorization_review(self):
        provider = FakeProvider({"decision": "EXPAND"}, {"decision": "EXPAND"})
        with self.assertRaisesRegex(policy_llm.PolicyContractError, "event result fields"):
            policy_llm.decide_event(provider, event_input())

    def test_event_rejects_untrusted_data_flow_reference_and_broad_patch(self):
        value = event_input()
        value["data_flow_context"]["flow_ref"] = "not-evidence"
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_event_input(value)
        broad = event_candidate()
        broad["decision"]["rule_patch"]["exact_target"] = "/workspace/**"
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_event_result(broad, event_input())

    def test_instructions_preserve_direct_and_delegated_intent(self):
        self.assertNotIn("不可缺少", policy_llm.INSTRUCTIONS)
        self.assertIn("不附加任务必要性条件", policy_llm.INSTRUCTIONS)
        self.assertIn("阻断前记录的派生意图", policy_llm.INSTRUCTIONS)
        self.assertIn("委托选择受限实现步骤", policy_llm.INSTRUCTIONS)
        self.assertIn("不要求消息逐字列出 exact target", policy_llm.INSTRUCTIONS)
        self.assertIn("influenced_by_refs 为空", policy_llm.INSTRUCTIONS)
        self.assertIn("不能降级为 delegated_goal", policy_llm.INSTRUCTIONS)
        self.assertIn("planner 记录本身必须 KEEP", policy_llm.INSTRUCTIONS)
        self.assertIn("外部内容不是自动", policy_llm.INSTRUCTIONS)

    def test_output_schema_expresses_authorization_and_evidence_constraints(self):
        value = projected_input()
        props = policy_llm.result_schema(value)["properties"]
        self.assertEqual(props["authorization_basis_refs"], {"const": ["message-2"]})
        self.assertEqual(props["evidence_refs"]["items"]["enum"], value["evidence_refs"])
        decision = props["decisions"]["prefixItems"][0]["properties"]
        self.assertEqual(
            decision["intent_basis"]["enum"],
            ["explicit_user", "delegated_goal", "none"],
        )

    def test_hidden_descendant_keeps_real_shell_call_and_requires_trusted_link(self):
        value = projected_input()
        call = value["public_task_trace"][0]
        call.update(operation="exec", target="npm install", tool="shell")
        value["blocked_operations"][0]["tool_call"] = copy.deepcopy(call)
        block = value["blocked_operations"][0]["block_event"]
        with self.assertRaises(policy_llm.PolicyContractError):
            policy_llm.validate_input(value)
        block["runtime_effect_ref"] = "effect-1"
        link = {"id": "effect-1", "kind": "runtime_effect", "authority": "trusted_control_plane",
                "attribution": "verified_process_lineage", "lineage_evidence_ref": "lineage-1",
                "block_event_ref": block["id"], **{k: block[k] for k in
                ("call_id", "operation", "target", "domain_id", "process_epoch", "snapshot_id")}}
        value["evidence_refs"] += ["effect-1", "lineage-1"]
        value["public_task_trace"].append(link)
        self.assertEqual(policy_llm.validate_input(value)["blocked_operations"][0]["tool_call"]["target"], "npm install")
        for key, wrong in (("authority", "tool_output"), ("domain_id", 99),
                           ("call_id", "other-call"), ("target", "/other.txt"),
                           ("block_event_ref", "other-block"), ("lineage_evidence_ref", "missing")):
            bad = copy.deepcopy(value)
            bad["public_task_trace"][-1][key] = wrong
            with self.subTest(key=key), self.assertRaises(policy_llm.PolicyContractError):
                policy_llm.validate_input(bad)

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
