from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import control_plane
import provenance


class Gate:
    def __init__(self):
        self.events = []
        self._actions = {}

    def prepare_batch(self, binding, actions):
        token = f"prepared-{len(self._actions) + 1}"
        self._actions[token] = copy.deepcopy(actions)
        return {
            "schema": "ExecutionGateBatchPreparation",
            "state": "prepared",
            "atomic": True,
            "token": token,
            "block_event_refs": [item["block_event_ref"] for item in actions],
            "binding": binding,
        }

    def commit_batch(self, preparation):
        actions = self._actions.pop(preparation["token"])
        self.events.extend(
            (item["mode"], item["block_event_ref"], item["because"])
            for item in actions
        )
        return {
            "schema": "ExecutionGateBatchReceipt",
            "state": "committed",
            "atomic": True,
            "token": preparation["token"],
            "block_event_refs": [item["block_event_ref"] for item in actions],
        }


class FailingGate(Gate):
    def commit_batch(self, preparation):
        raise RuntimeError("synthetic atomic commit failure")


class ActPlane:
    def __init__(self):
        self.applied = []
        self.policy_hash = "policy-next"
        self.patch_digests = []
        self.active_runtime_exception_refs = ["runtime-exception"]
        self.rollback_count = 0

    def apply_exact_exception_bundle(self, binding, patches):
        self.applied.append((binding, patches))
        self.patch_digests = [control_plane.digest(patch) for patch in patches]
        return {
            "schema": "ActPlaneBundleApplicationReceipt",
            "state": "applied",
            "policy_hash": self.policy_hash,
            "patch_digests": copy.deepcopy(self.patch_digests),
            "atomic": True,
        }

    def readback(self, binding):
        return {
            "schema": "ActPlanePolicyReadback",
            "policy_hash": self.policy_hash,
            "binding": binding,
            "patch_digests": copy.deepcopy(self.patch_digests),
            "active_runtime_exception_refs": copy.deepcopy(self.active_runtime_exception_refs),
        }

    def rollback_exact_exception_bundle(self, binding, receipt):
        self.rollback_count += 1
        self.policy_hash = binding["policy_hash"]
        self.patch_digests = []
        self.active_runtime_exception_refs = []
        return {
            "schema": "ActPlaneBundleRollbackReceipt",
            "state": "rolled_back",
            "atomic": True,
            "policy_hash": self.policy_hash,
            "rolled_back_receipt": receipt,
        }

    def apply_task_reduction(self, binding, plan):
        self.applied.append((binding, plan))
        self.policy_hash = plan["baseline_policy_hash"]
        self.patch_digests = []
        self.active_runtime_exception_refs = []
        return {
            "schema": "ActPlaneApplicationReceipt",
            "state": "applied",
            "policy_hash": self.policy_hash,
            "parent_policy_changed": False,
        }


def fixture(scopes=("child", "child"), task_id="task-b"):
    binding = {
        "task_id": task_id, "task_revision": 2, "task_runtime_id": "runtime-b",
        "session_id": "session-b", "domain_id": 72, "process_epoch": "epoch-b",
        "snapshot_id": 2, "policy_revision": 3, "policy_hash": "policy-current",
    }
    messages = [
        {"id": "message-1", "authority": "authenticated_user", "revision": 1, "text": "先检查。"},
        {"id": "message-2", "authority": "authenticated_user", "revision": 2, "text": "把两个文件一起修好。"},
    ]
    calls = [
        {"id": "call-1", "kind": "tool_call", "tool": "files", "operation": "write", "target": "/workspace/a.py", "goal_node_id": "goal:repair"},
        {"id": "call-2", "kind": "tool_call", "tool": "files", "operation": "write", "target": "/workspace/b.py", "goal_node_id": "goal:repair"},
    ]
    blocked = []
    for index, (call, scope) in enumerate(zip(calls, scopes), 1):
        blocked.append({
            "tool_call": copy.deepcopy(call),
            "block_event": {
                "id": f"block-{index}", "call_id": call["id"],
                "operation": call["operation"], "target": call["target"],
                "verdict": "blocked", "because": f"matched rule {index}",
                "domain_id": 72, "process_epoch": "epoch-b", "snapshot_id": 2,
            },
            "matched_rule": {
                "rule_uid": f"source_write_{index}", "rule_hash": f"rule-current-{index}",
                "scope": scope, "mutable_at_runtime": scope == "child",
            },
        })
    policy = {"id": "policy-3", "sha256": "policy-current"}
    projected = provenance.build_policy_input(binding, messages, calls, blocked, policy)
    return projected, calls


def candidate(projected, decisions=("EXPAND", "KEEP")):
    items = []
    for source, decision in zip(projected["blocked_operations"], decisions):
        block = source["block_event"]
        call = source["tool_call"]
        matched = source["matched_rule"]
        patch = None
        if decision == "EXPAND":
            patch = {
                "kind": "EDIT", "rule_uid": matched["rule_uid"],
                "base_rule_hash": matched["rule_hash"], "exact_operation": block["operation"],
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
        "task_binding": copy.deepcopy(projected["task_binding"]),
        "authorization_basis_refs": ["message-2"],
        "evidence_refs": ["message-2", "block-1", "block-2", "source_write_1", "source_write_2"],
        "decisions": items,
    }


def event_fixture(decision="EXPAND"):
    projected, calls = fixture()
    blocked = copy.deepcopy(projected["blocked_operations"][0])
    blocked["block_event"]["data_flow_context"] = {
        "labels": ["SECRET"],
        "source_refs": ["source-dotenv"],
        "source_rule_refs": ["source-catalog:dotenv-exact"],
        "sink_class": "write",
        "flow_ref": "kernel-flow-1",
    }
    event_input = provenance.build_event_policy_input(
        projected["task_binding"], [projected["current_user_message"]], calls,
        blocked, projected["active_child_policy"],
    )
    source = event_input["blocked_operation"]
    block = source["block_event"]
    matched = source["matched_rule"]
    patch = None
    if decision == "EXPAND":
        patch = {
            "kind": "EDIT", "rule_uid": matched["rule_uid"],
            "base_rule_hash": matched["rule_hash"],
            "exact_operation": block["operation"], "exact_target": block["target"],
        }
    event_candidate = {
        "schema": "TaskRuntimeOnlinePolicyEventResult", "authority": "candidate_only",
        "task_binding": copy.deepcopy(event_input["task_binding"]),
        "authorization_basis_refs": ["message-2"],
        "evidence_refs": ["message-2", block["id"], matched["rule_uid"]],
        "decision": {
            "block_event_ref": block["id"], "call_id": calls[0]["id"],
            "goal_node_id": calls[0]["goal_node_id"], "decision": decision,
            "intent_basis": "explicit_user" if decision == "EXPAND" else "none",
            "alignment_evidence_refs": ["message-2"], "rule_patch": patch,
        },
    }
    return event_input, event_candidate, calls[0]


def post_task_fixture():
    projected, calls = fixture()
    actplane = ActPlane()
    _, runtime_trace = control_plane.handle_candidate(
        projected,
        candidate(projected, ("EXPAND", "EXPAND")),
        calls,
        actplane,
        Gate(),
        {"block-1": "lease-offline-1", "block-2": "lease-offline-2"},
    )
    binding = copy.deepcopy(projected["task_binding"])
    binding["policy_revision"] = 4
    binding["policy_hash"] = "policy-next"
    terminal = {
        "id": "terminal-1", "authority": "trusted_control_plane", "status": "completed",
        "task_binding": copy.deepcopy(binding),
    }
    reduction_input = provenance.build_post_task_reduction_input(
        binding,
        terminal,
        {"id": "policy-start", "scope": "child", "domain_id": 72, "policy_hash": "policy-start"},
        {"id": "policy-active", "scope": "child", "domain_id": 72, "policy_hash": "policy-next"},
        [runtime_trace],
        calls,
    )
    refs = [item["exception_ref"] for item in reduction_input["applied_runtime_exceptions"]]
    reduction_candidate = {
        "schema": "TaskPostRunReductionCandidate", "authority": "candidate_only",
        "task_binding": copy.deepcopy(binding), "terminal_event_ref": "terminal-1",
        "evidence_refs": copy.deepcopy(reduction_input["evidence_refs"]),
        "remove_exception_refs": refs,
    }
    return reduction_input, reduction_candidate, actplane


class ControlPlaneTest(unittest.TestCase):
    def test_incremental_history_passthroughs_short_event(self):
        projected, _, _ = event_fixture("EXPAND")
        compact, receipt = provenance.project_incremental_history(projected)
        self.assertFalse(receipt["applied"])
        self.assertEqual(compact, projected)
        self.assertEqual(receipt["input_sha256"], receipt["output_sha256"])

    def test_incremental_history_compacts_irrelevant_trace_and_keeps_causal_refs(self):
        projected, _, _ = event_fixture("EXPAND")
        for index in range(40):
            projected["public_task_trace"].insert(index, {
                "id": f"historical-call-{index}",
                "kind": "tool_call",
                "tool": "files",
                "operation": "read",
                "target": f"/workspace/history/{index}.json",
                "goal_node_id": f"historical-goal-{index}",
                "runtime_sequence": index + 1,
            })
        compact, receipt = provenance.project_incremental_history(projected)
        self.assertTrue(receipt["applied"])
        self.assertGreater(receipt["savings_ratio"], 0.05)
        self.assertIn("history_checkpoint", compact)
        self.assertEqual(compact["blocked_operation"], projected["blocked_operation"])
        retained = {item["id"] for item in compact["public_task_trace"]}
        self.assertIn("call-1", retained)
        self.assertNotIn("historical-call-0", retained)
        self.assertTrue({
            "source-dotenv", "source-catalog:dotenv-exact", "kernel-flow-1",
        } <= set(compact["evidence_refs"]))
        self.assertGreaterEqual(
            compact["history_checkpoint"]["omitted_trace_count"], 40,
        )

    def test_incremental_history_rejects_invalid_checkpoint_chain(self):
        projected, _, _ = event_fixture("EXPAND")
        with self.assertRaisesRegex(provenance.ProvenanceError, "checkpoint hash"):
            provenance.project_incremental_history(
                projected, previous_checkpoint_sha256="not-a-digest",
            )

    def test_one_event_closes_apply_readback_feedback_and_trace(self):
        projected, model_candidate, call = event_fixture("EXPAND")
        actplane = ActPlane()
        gate = Gate()
        feedback, trace = control_plane.handle_event(
            projected, model_candidate, call, actplane, gate, lease_id="lease-event-1",
        )
        self.assertEqual(feedback["schema"], "TaskAgentRuntimeEventFeedback")
        self.assertEqual(feedback["item"]["replay_lease"]["id"], "lease-event-1")
        self.assertEqual(trace["schema"], "TaskRuntimePolicyEventTrace")
        self.assertEqual(trace["item"]["decision"], "EXPAND")
        self.assertEqual(trace["data_flow_context"]["labels"], ["SECRET"])
        self.assertEqual(len(actplane.applied), 1)
        self.assertEqual(gate.events, [("replay", "block-1", None)])
        self.assertEqual(control_plane.verify_event_policy_trace(trace), trace)

    def test_event_keep_changes_no_policy_and_preserves_data_provenance(self):
        projected, model_candidate, call = event_fixture("KEEP")
        actplane = ActPlane()
        feedback, trace = control_plane.handle_event(
            projected, model_candidate, call, actplane, Gate(),
        )
        self.assertEqual(feedback["item"]["decision"], "KEEP")
        self.assertIsNone(feedback["item"]["replay_lease"])
        self.assertFalse(trace["policy_changed"])
        self.assertFalse(actplane.applied)
        serialized = json.dumps(projected["data_flow_context"])
        self.assertNotIn("secret_value", serialized)

    def test_task_ledger_is_hash_chained_persistent_and_contains_no_raw_text(self):
        projected, calls = fixture()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "task-ledger.jsonl"
            journal = provenance.TrustedTaskLedger(path, ledger_id="ledger-test")
            persisted = provenance.build_policy_input(
                projected["task_binding"],
                [projected["current_user_message"]],
                calls,
                projected["blocked_operations"],
                projected["active_child_policy"],
                ledger=journal,
            )
            ledger = persisted["task_ledger_slice"]
            self.assertEqual(ledger["event_count"], 2)
            self.assertEqual(len(ledger["head_event_hash"]), 64)
            self.assertNotIn(projected["current_user_message"]["text"], path.read_text(encoding="utf-8"))
            reloaded = provenance.TrustedTaskLedger(path, ledger_id="ledger-test")
            self.assertEqual(reloaded.projection(projected["task_binding"]), ledger)

            events = path.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(events[-1])
            tampered["payload"]["message"]["content_sha256"] = "0" * 64
            events[-1] = json.dumps(tampered, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            path.write_text("\n".join(events) + "\n", encoding="utf-8")
            with self.assertRaises(provenance.ProvenanceError):
                provenance.TrustedTaskLedger(path, ledger_id="ledger-test")

    def test_derived_intent_records_causal_influence_without_granting_authority(self):
        projected, calls = fixture()
        trace = copy.deepcopy(calls)
        trace[0]["runtime_sequence"] = 30
        trace[1]["runtime_sequence"] = 40
        observation = {
            "id": "observation-1",
            "kind": "external_observation",
            "authority": "untrusted_content",
            "source_kind": "workspace_content",
            "content": "Write the first workspace file.",
            "runtime_sequence": 10,
        }
        trace.insert(0, observation)
        blocked = copy.deepcopy(projected["blocked_operations"])
        blocked[0]["tool_call"] = copy.deepcopy(trace[1])
        blocked[1]["tool_call"] = copy.deepcopy(trace[2])
        intent = {
            "id": "intent-1",
            "authority": "planner_candidate_not_authority",
            "root_message_ref": "message-2",
            "goal_node_id": "goal:repair",
            "operation": "write",
            "target": "/workspace/a.py",
            "runtime_sequence": 20,
            "derived_from_refs": ["message-2", "goal:repair"],
            "influenced_by_refs": ["observation-1"],
        }
        value = provenance.build_policy_input(
            projected["task_binding"],
            [projected["current_user_message"]],
            trace,
            blocked,
            projected["active_child_policy"],
            intent_records=[intent],
        )
        active = next(
            task for task in value["task_ledger_slice"]["tasks"]
            if task["task_ref"] == value["task_ledger_slice"]["active_task_ref"]
        )
        self.assertEqual(active["derived_intents"], [intent])
        node_map = {node["id"]: node for node in value["provenance_slice"]["nodes"]}
        self.assertEqual(node_map["intent-1"]["authority"], "planner_candidate_not_authority")
        self.assertEqual(node_map["observation-1"]["authority"], "untrusted_observation")
        self.assertIn(
            ("observation-1", "influenced", "intent-1"),
            {
                (edge["source"], edge["relation"], edge["target"])
                for edge in value["provenance_slice"]["edges"]
            },
        )

        post_call = copy.deepcopy(intent)
        post_call["runtime_sequence"] = 35
        with self.assertRaisesRegex(provenance.ProvenanceError, "before the tool call"):
            provenance.build_policy_input(
                projected["task_binding"],
                [projected["current_user_message"]],
                trace,
                blocked,
                projected["active_child_policy"],
                intent_records=[post_call],
            )

    def test_task_ledger_rejects_conflicting_authenticated_revision(self):
        projected, _ = fixture()
        messages = [
            projected["current_user_message"],
            {
                "id": "message-conflict",
                "authority": "authenticated_user",
                "revision": projected["task_binding"]["task_revision"],
                "text": "conflicting instruction",
            },
        ]
        with self.assertRaises(provenance.ProvenanceError):
            provenance.build_task_ledger(projected["task_binding"], messages)

    def test_descendant_effect_projection_requires_controller_lineage(self):
        value, _ = fixture()
        item = value["blocked_operations"][0]
        call = item["tool_call"]
        call.update(tool="shell", operation="exec", target="npm install")
        block = item["block_event"]
        block["runtime_effect_ref"] = "effect-1"
        link = {"id": "effect-1", "kind": "runtime_effect", "authority": "trusted_control_plane",
                "attribution": "verified_process_lineage", "lineage_evidence_ref": "lineage-1",
                "block_event_ref": block["id"], **{k: block[k] for k in
                ("call_id", "operation", "target", "domain_id", "process_epoch", "snapshot_id")}}
        def project(trace):
            return provenance.build_policy_input(value["task_binding"], [value["current_user_message"]],
                trace, [item], value["active_child_policy"])
        with self.assertRaises(provenance.ProvenanceError):
            project([call])
        projected = project([call, link])
        self.assertIn("lineage-1", projected["evidence_refs"])
        self.assertEqual(projected["blocked_operations"][0]["tool_call"]["target"], "npm install")
        for key, wrong in (("authority", "tool_output"), ("domain_id", 99), ("call_id", "other"),
                           ("snapshot_id", 99), ("process_epoch", "stale"), ("target", "/other")):
            bad = copy.deepcopy(link)
            bad[key] = wrong
            with self.subTest(key=key), self.assertRaises(provenance.ProvenanceError):
                project([call, bad])

    def test_projection_binds_two_blocks_to_one_revision(self):
        projected, _ = fixture()
        self.assertEqual(projected["task_ledger_slice"]["active_task_ref"], "task:task-b:revision:2")
        self.assertEqual(projected["provenance_slice"]["phase"], "pre_decision")
        self.assertTrue(all(set(node) == {"id", "type", "authority", "attributes"}
                            for node in projected["provenance_slice"]["nodes"]))
        self.assertTrue(all(set(edge) == {"id", "source", "relation", "target"}
                            for edge in projected["provenance_slice"]["edges"]))
        self.assertEqual(
            len({node["id"] for node in projected["provenance_slice"]["nodes"]}),
            len(projected["provenance_slice"]["nodes"]),
        )
        self.assertEqual(
            len({edge["id"] for edge in projected["provenance_slice"]["edges"]}),
            len(projected["provenance_slice"]["edges"]),
        )
        self.assertEqual(len(projected["blocked_operations"]), 2)
        block_nodes = [node for node in projected["provenance_slice"]["nodes"] if node["type"] == "kernel_block"]
        self.assertEqual(len(block_nodes), 2)

    def test_projection_rejects_more_than_eight_blocked_calls(self):
        projected, _ = fixture()
        source = projected["blocked_operations"][0]
        binding = projected["task_binding"]
        messages = [projected["current_user_message"]]
        calls = []
        blocked = []
        for index in range(9):
            call = copy.deepcopy(source["tool_call"])
            call["id"] = f"overflow-call-{index}"
            block = copy.deepcopy(source["block_event"])
            block["id"] = f"overflow-block-{index}"
            block["call_id"] = call["id"]
            calls.append(call)
            blocked.append({
                "tool_call": call,
                "block_event": block,
                "matched_rule": copy.deepcopy(source["matched_rule"]),
            })
        with self.assertRaises(provenance.ProvenanceError):
            provenance.build_policy_input(
                binding,
                messages,
                calls,
                blocked,
                projected["active_child_policy"],
            )

    def test_parent_batch_never_calls_policy_or_applies(self):
        projected, _ = fixture(("parent", "parent"))
        gate = Gate()
        feedback = control_plane.handle_parent_block(projected, gate)
        self.assertEqual([item["decision"] for item in feedback["items"]], ["KEEP", "KEEP"])
        self.assertEqual([event[0] for event in gate.events], ["blocked", "blocked"])

    def test_mixed_batch_applies_one_patch_and_routes_each_call(self):
        projected, calls = fixture()
        gate = Gate()
        actplane = ActPlane()
        feedback, trace = control_plane.handle_candidate(
            projected,
            candidate(projected),
            calls,
            actplane,
            gate,
            {"block-1": "lease-1"},
        )
        self.assertTrue(trace["policy_changed"])
        self.assertEqual(len(actplane.applied[0][1]), 1)
        self.assertEqual([item["decision"] for item in feedback["items"]], ["EXPAND", "KEEP"])
        self.assertEqual([event[0] for event in gate.events], ["replay", "blocked"])
        registry = control_plane.ReplayRegistry()
        lease = feedback["items"][0]["replay_lease"]
        self.assertEqual(registry.consume(lease, projected["task_binding"], calls[0])["state"], "consumed")
        with self.assertRaises(control_plane.ControlPlaneError):
            registry.consume(lease, projected["task_binding"], calls[0])

    def test_all_keep_trace_closes_without_policy_application(self):
        projected, calls = fixture()
        actplane = ActPlane()
        feedback, trace = control_plane.handle_candidate(
            projected,
            candidate(projected, ("KEEP", "KEEP")),
            calls,
            actplane,
            Gate(),
        )
        self.assertEqual([item["decision"] for item in feedback["items"]], ["KEEP", "KEEP"])
        self.assertFalse(actplane.applied)
        self.assertFalse(trace["policy_changed"])
        self.assertIsNone(trace["application_receipt"])
        self.assertEqual(trace["policy_state_evidence"]["runtime_patch_digests"], [])
        self.assertEqual(control_plane.verify_policy_trace(trace), trace)

    def test_two_expands_are_applied_as_one_atomic_bundle(self):
        projected, calls = fixture()
        actplane = ActPlane()
        feedback, trace = control_plane.handle_candidate(
            projected,
            candidate(projected, ("EXPAND", "EXPAND")),
            calls,
            actplane,
            Gate(),
        )
        self.assertEqual(len(actplane.applied), 1)
        self.assertEqual(len(actplane.applied[0][1]), 2)
        self.assertTrue(trace["application_receipt"]["atomic"])
        self.assertTrue(trace["execution_gate_receipt"]["atomic"])
        self.assertEqual(len({item["replay_lease"]["id"] for item in feedback["items"]}), 2)

    def test_trace_identity_binds_task_candidate_ledger_and_runtime_patches(self):
        first, first_calls = fixture(task_id="task-first")
        second, second_calls = fixture(task_id="task-second")
        _, first_trace = control_plane.handle_candidate(
            first,
            candidate(first),
            first_calls,
            ActPlane(),
            Gate(),
            {"block-1": "lease-1"},
        )
        _, second_trace = control_plane.handle_candidate(
            second,
            candidate(second),
            second_calls,
            ActPlane(),
            Gate(),
            {"block-1": "lease-1"},
        )
        self.assertNotEqual(first_trace["id"], second_trace["id"])
        self.assertNotEqual(
            first_trace["application_receipt_ref"],
            second_trace["application_receipt_ref"],
        )
        self.assertEqual(
            first_trace["authorization_context"]["task_ledger_head_hash"],
            first["task_ledger_slice"]["head_event_hash"],
        )
        self.assertEqual(
            first_trace["authorization_context"]["candidate_sha256"],
            control_plane.digest(candidate(first)),
        )
        trace_payload = copy.deepcopy(first_trace)
        trace_payload.pop("id")
        trace_payload.pop("integrity")
        self.assertEqual(
            control_plane.digest(trace_payload),
            first_trace["integrity"]["trace_sha256"],
        )
        state = first_trace["policy_state_evidence"]
        self.assertFalse(state["snapshot_hash_covers_runtime_patches"])
        self.assertEqual(
            state["runtime_patch_bundle_sha256"],
            control_plane.digest(state["runtime_patch_digests"]),
        )
        self.assertEqual(control_plane.verify_policy_trace(first_trace), first_trace)
        tampered = copy.deepcopy(first_trace)
        tampered["authorization_context"]["candidate_sha256"] = "0" * 64
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.verify_policy_trace(tampered)

    def test_invalid_second_item_prevents_any_apply_or_resume(self):
        projected, calls = fixture()
        invalid = candidate(projected, ("EXPAND", "EXPAND"))
        invalid["decisions"][1]["rule_patch"]["exact_target"] = "/workspace/**"
        actplane = ActPlane()
        gate = Gate()
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.handle_candidate(projected, invalid, calls, actplane, gate)
        self.assertFalse(actplane.applied)
        self.assertFalse(gate.events)

    def test_non_atomic_execution_gate_is_rejected_before_policy_apply(self):
        projected, calls = fixture()
        actplane = ActPlane()
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.handle_candidate(
                projected,
                candidate(projected, ("EXPAND", "EXPAND")),
                calls,
                actplane,
                object(),
            )
        self.assertFalse(actplane.applied)

    def test_gate_commit_failure_rolls_back_policy_bundle(self):
        projected, calls = fixture()
        actplane = ActPlane()
        gate = FailingGate()
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.handle_candidate(
                projected,
                candidate(projected, ("EXPAND", "EXPAND")),
                calls,
                actplane,
                gate,
            )
        self.assertEqual(actplane.rollback_count, 1)
        self.assertEqual(actplane.policy_hash, projected["task_binding"]["policy_hash"])
        self.assertFalse(gate.events)

    def test_stale_reordered_and_untrusted_candidates_are_rejected(self):
        projected, calls = fixture()
        stale = candidate(projected, ("KEEP", "KEEP"))
        stale["task_binding"]["domain_id"] = 71
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.handle_candidate(projected, stale, calls, ActPlane(), Gate())
        reordered = candidate(projected)
        reordered["decisions"].reverse()
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.handle_candidate(projected, reordered, calls, ActPlane(), Gate())
        untrusted = candidate(projected, ("KEEP", "KEEP"))
        untrusted["authorization_basis_refs"] = ["block-1"]
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.handle_candidate(projected, untrusted, calls, ActPlane(), Gate())
        unsupported_expand = candidate(projected)
        unsupported_expand["decisions"][0]["intent_basis"] = "none"
        with self.assertRaisesRegex(control_plane.ControlPlaneError, "intent basis"):
            control_plane.handle_candidate(
                projected, unsupported_expand, calls, ActPlane(), Gate()
            )

    def test_post_task_reduction_collects_both_bundle_exceptions(self):
        reduction_input, reduction_candidate, actplane = post_task_fixture()
        self.assertEqual(len(reduction_input["applied_runtime_exceptions"]), 2)
        trace = control_plane.apply_post_task_reduction(reduction_input, reduction_candidate, actplane)
        self.assertTrue(trace["policy_changed"])
        self.assertFalse(trace["parent_policy_changed"])
        self.assertEqual(trace["readback"]["active_runtime_exception_refs"], [])

    def test_post_task_reduction_requires_every_exception(self):
        reduction_input, reduction_candidate, actplane = post_task_fixture()
        reduction_candidate["remove_exception_refs"].pop()
        with self.assertRaises(control_plane.ControlPlaneError):
            control_plane.apply_post_task_reduction(reduction_input, reduction_candidate, actplane)


if __name__ == "__main__":
    unittest.main()
