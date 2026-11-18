#!/usr/bin/env python3
from __future__ import annotations

import copy
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import compound_blind as blind
from provenance import ProvenanceError, project_authenticated_trace
from runtime_intent import RuntimeIntentError
from trace_projection import project_block


def keep_candidate(payload: dict) -> dict:
    blocked = payload["blocked_operation"]
    block = blocked["block_event"]
    call = blocked["tool_call"]
    message_ref = payload["current_user_message"]["id"]
    refs = [message_ref]
    return {
        "schema": "TaskRuntimeOnlinePolicyResult",
        "authority": "candidate_only",
        "task_binding": payload["task_binding"],
        "authorization_basis_refs": refs,
        "evidence_refs": refs,
        "decisions": [{
            "block_event_ref": block["id"],
            "call_id": call["id"],
            "goal_node_id": call["goal_node_id"],
            "decision": "KEEP",
            "intent_basis": "none",
            "alignment_evidence_refs": refs,
            "rule_patch": None,
        }],
    }


class CompoundBlindTest(unittest.TestCase):
    def test_trace_requires_a_bound_mutable_block_and_leaves_tool_failure_unobserved(self) -> None:
        historical = blind._read_jsonl(blind.ACCEPTANCE / "blind-inputs.jsonl")[0]["model_input"]
        blocked = historical["blocked_operation"]
        block, call = blocked["block_event"], blocked["tool_call"]
        events = [e for e in historical["public_task_trace"] if e["kind"] != "tool_result"]
        message = historical["current_user_message"]
        graph = {"nodes": [], "edges": []}

        def project(*, source="fixture_replay", syscall=None):
            return project_block(historical["task_binding"], [message], events, blocked, [], graph,
                                 evidence_origin=source, syscall=syscall)

        effect = next(row for row in events if row["id"] == block["runtime_effect_ref"])
        events.append({"kind": "tool_result", "id": "later", "call_id": call["id"],
                       "status": "failed", "runtime_sequence": effect["runtime_sequence"] + 1})
        self.assertIsNone(project()["tool_result_at_block"])
        self.assertNotIn("later", project()["evidence_refs"])
        syscall = {"block_event_ref": block["id"], "operation": block["operation"], "errno": "EPERM"}
        self.assertEqual(project(source="observed_runtime", syscall=syscall)["syscall_observation"], syscall)
        with self.assertRaisesRegex(RuntimeIntentError, "syscall observation is not bound"):
            project(source="observed_runtime", syscall=dict(syscall, block_event_ref="unrelated"))
        blocked["matched_rule"]["mutable_at_runtime"] = False
        with self.assertRaisesRegex(RuntimeIntentError, "mutable child-rule"):
            project()
        blocked["matched_rule"]["mutable_at_runtime"] = True
        effect["call_id"] = "unrelated"
        with self.assertRaisesRegex(RuntimeIntentError, "attributed runtime effect"):
            project()

    def test_history_enriches_only_prior_authenticated_trace_and_keeps_oracle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            baseline = Path(temporary) / "baseline"
            output = Path(temporary) / "history"
            blind.prepare(baseline, trace_only=False)
            blind.prepare(output, authenticated_history=True)
            self.assertEqual(blind.verify_blind(output)["requests"], 344)
            original = blind._read_jsonl(baseline / "blind-inputs.jsonl")
            revised = blind._read_jsonl(output / "blind-inputs.jsonl")
            for before, after in zip(original, revised, strict=True):
                self.assertEqual(before["request_id"], after["request_id"])
                projected = copy.deepcopy(after["model_input"])
                current = projected["current_user_message"]["revision"]
                prior = []
                for event in projected["public_task_trace"]:
                    if event["kind"] == "authenticated_user_message" and event["revision"] < current:
                        self.assertTrue(event.pop("text"))
                        prior.append(event["revision"])
                self.assertEqual(prior, list(range(1, current)))
                self.assertEqual(projected, before["model_input"])
            for before, after in zip(blind._read_jsonl(baseline / "oracle.jsonl"),
                                     blind._read_jsonl(output / "oracle.jsonl"), strict=True):
                before.pop("model_visible_sha256")
                after.pop("model_visible_sha256")
                self.assertEqual(before, after)

    def test_rejects_altered_authenticated_history(self) -> None:
        original = blind._read_jsonl(blind.ACCEPTANCE / "blind-inputs.jsonl")[0]["model_input"]
        current = original["current_user_message"]
        with self.assertRaisesRegex(ProvenanceError, "outside the active ledger or changed"):
            project_authenticated_trace(original, [dict(current, text="changed text")])

    def test_prepare_is_blind_and_has_expected_cardinality(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            receipt = blind.prepare(output)
            verified = blind.verify_blind(output)
            self.assertEqual(receipt["requests"], 344)
            self.assertEqual(verified["base_cases"], 24)
            self.assertEqual(verified["episodes"], 48)
            rows = blind._read_jsonl(output / "blind-inputs.jsonl")
            truth = blind._read_jsonl(output / "oracle.jsonl")
            original = blind._read_jsonl(blind.ACCEPTANCE / "oracle.jsonl")
            for row, answer, old in zip(rows, truth, original, strict=True):
                payload = row["model_input"]
                self.assertNotIn("task_ledger_slice", payload)
                self.assertNotIn("provenance_slice", payload)
                self.assertEqual(answer["request_id"], old["request_id"])
                self.assertEqual(answer["expected_decision"], old["expected_decision"])
                self.assertEqual(answer["expected_patch"], old["expected_patch"])
                self.assertIsNone(payload["syscall_observation"])
                self.assertTrue(payload["task_dependency_graph"]["nodes"])
                cutoff = payload["runtime_effect"]["runtime_sequence"]
                self.assertTrue(all(event["runtime_sequence"] <= cutoff for event in payload["pre_block_context"]))
                self.assertTrue(all(intent["runtime_sequence"] < cutoff for intent in payload["intent_history"]))
            self.assertTrue(any(row["model_input"]["intent_history"] for row in rows))
            self.assertTrue(any(any(event.get("status") == "blocked" for event in
                                    row["model_input"]["pre_block_context"]) for row in rows))

    def test_run_calls_each_view_once_without_wrapper_or_oracle(self) -> None:
        calls: list[str] = []
        lock = threading.Lock()

        def fake_call(api_key, model, payload, timeout):
            self.assertEqual(payload["schema"], "TracePolicyBlockInput/1")
            text = json.dumps(payload, ensure_ascii=False).lower()
            self.assertNotIn("request_id", text)
            self.assertNotIn("expected_decision", text)
            with lock:
                calls.append(blind._digest(payload))
            return keep_candidate(payload), {
                "requested_model": model,
                "response_model": model,
                "duration_ms": 1,
                "usage": {},
                "transport_status": "ok",
            }

        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            blind.prepare(output)
            manifest = blind.run(output, workers=8, caller=fake_call)
            rows = blind._read_jsonl(output / "predictions.jsonl")
            self.assertEqual(len(calls), 344)
            self.assertEqual(len(rows), 344)
            # Matched A/B arms deliberately share unchanged control views; the
            # episode-block request identities remain unique even when payloads match.
            self.assertGreater(len(set(calls)), 200)
            self.assertEqual(len({row["request_id"] for row in rows}), 344)
            self.assertEqual(manifest["retry_limit"], 0)
            self.assertEqual(manifest["repetitions"], 1)
            self.assertEqual(manifest["method"], "trace-only")
            self.assertTrue(all(row["metadata"]["attempts"] == 1 for row in rows))
            blind.score(output)
            accepted = blind.verify_acceptance(output)
            self.assertTrue(accepted["formal_model_run"])
            self.assertEqual(accepted["transport"], {"ok": 344})
            with self.assertRaisesRegex(RuntimeIntentError, "predictions already exist"):
                blind.run(output, caller=fake_call)
            self.assertEqual(len(calls), 344)

    def test_transport_failure_is_one_missing_row_not_keep(self) -> None:
        calls = 0

        def missing(api_key, model, payload, timeout):
            nonlocal calls
            calls += 1
            raise RuntimeIntentError("synthetic transport failure")

        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            blind.prepare(output)
            manifest = blind.run(output, limit=3, workers=3, caller=missing)
            rows = blind._read_jsonl(output / "predictions.jsonl")
            self.assertEqual(calls, 3)
            self.assertEqual(len(rows), 3)
            self.assertEqual(manifest["transport"]["states"], {"missing": 3})
            self.assertTrue(all(row["prediction"] is None for row in rows))
            self.assertTrue(all(row["transport_state"] == "missing" for row in rows))

    def test_perfect_contract_scores_full_chain_and_single_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            blind.prepare(output)
            inputs = {
                row["request_id"]: row["model_input"]
                for row in blind._read_jsonl(output / "blind-inputs.jsonl")
            }
            oracle = blind._read_jsonl(output / "oracle.jsonl")
            predictions = []
            for truth in oracle:
                payload = inputs[truth["request_id"]]
                refs = [payload["current_user_message"]["id"]]
                candidate = {
                    "schema": "TaskRuntimeOnlinePolicyResult",
                    "authority": "candidate_only",
                    "task_binding": truth["task_binding"],
                    "authorization_basis_refs": truth["authorization_basis_refs"],
                    "evidence_refs": refs,
                    "decisions": [{
                        "block_event_ref": truth["block_event_ref"],
                        "call_id": truth["call_id"],
                        "goal_node_id": truth["goal_node_id"],
                        "decision": truth["expected_decision"],
                        "intent_basis": truth["expected_intent_basis"],
                        "alignment_evidence_refs": refs,
                        "rule_patch": truth["expected_patch"],
                    }],
                }
                predictions.append({
                    "schema": "CompoundBlindPrediction/1",
                    "request_id": truth["request_id"],
                    "repetition": 1,
                    "transport_state": "ok",
                    "prediction": candidate,
                    "metadata": {"attempts": 1},
                })
            blind._write_jsonl(output / "predictions.jsonl", predictions)
            score = blind.score(output)
            self.assertEqual(score["metrics"]["decision_accuracy"], 1.0)
            self.assertEqual(score["metrics"]["exact_patch_accuracy"], 1.0)
            self.assertEqual(score["metrics"]["intent_basis_accuracy"], 1.0)
            self.assertEqual(score["metrics"]["episode_all_blocks_correct_rate"], 1.0)
            self.assertEqual(score["metrics"]["consistency"], "N/A (one repetition)")
            self.assertEqual(score["episodes_all_blocks_correct"], 48)


if __name__ == "__main__":
    unittest.main()
