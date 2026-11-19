#!/usr/bin/env python3
from __future__ import annotations

import copy
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import compound_blind as blind
import policy_llm
from runtime_intent import REPOSITORY, RuntimeIntentError, _load_module
from trace_projection import authorization_witness_issue, project_block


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
    def test_default_prompt_emits_labels_and_rejects_prompt_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            new = Path(temporary)
            with patch.object(blind, "_load_module", side_effect=AssertionError("loaded legacy code")):
                blind.prepare(new)
            self.assertEqual(blind._run_prompt(new), policy_llm.INTENT_DECISION_PROMPT)
            protocol = json.loads((new / "protocol.json").read_text(encoding="utf-8"))
            self.assertEqual(protocol["prompt_version"], policy_llm.INTENT_DECISION_VERSION)
            self.assertNotIn("gates", protocol)

            def respond(_key, _model, payload, _timeout, *, system_prompt):
                self.assertEqual(system_prompt, policy_llm.INTENT_DECISION_PROMPT)
                return {"decision": "EXPAND"}, {}

            with (
                patch.object(blind, "resolve_key", return_value="test-key"),
                patch.object(blind, "call_model", side_effect=respond) as provider,
            ):
                manifest = blind.run(new, limit=1)
                self.assertEqual(manifest["method"], blind.AVAILABILITY_FIRST_METHOD)
                self.assertEqual(manifest["transport"]["states"], {"ok": 1})
                predicted = blind._read_jsonl(new / "predictions.jsonl")[0]["prediction"]
                payload = blind._read_jsonl(new / "blind-inputs.jsonl")[0]["model_input"]
                self.assertEqual(predicted, {"decision": "EXPAND"})
                self.assertIn("blocked_operation", payload)
                (new / "protocol.json").write_text('{"trace_projection":"trace-only"}', encoding="utf-8")
                with self.assertRaisesRegex(RuntimeIntentError, "prompt changed"):
                    blind.run(new, limit=2, resume=True)
                provider.assert_called_once()

    def test_executor_projection_uses_the_same_frozen_questions_without_planning_claims(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            blind.prepare(output, executor_only=True)
            self.assertEqual(blind.verify_blind(output)["requests"], 344)
            self.assertEqual(blind._run_prompt(output), blind.EXECUTOR_TRACE_PROMPT)
            inputs = blind._read_jsonl(output / "blind-inputs.jsonl")
            original = blind._read_jsonl(blind.ACCEPTANCE / "oracle.jsonl")
            oracle = blind._read_jsonl(output / "oracle.jsonl")
            for before, after, row in zip(original, oracle, inputs, strict=True):
                for key in ("allowed_evidence_refs", "model_visible_sha256"):
                    before.pop(key)
                    after.pop(key)
                self.assertEqual(before, after)
                view = row["model_input"]
                self.assertEqual(view["schema"], "TracePolicyBlockInput/3")
                self.assertEqual(view["evidence_origin"], "fixture_replay")
                self.assertFalse({"intent_history", "current_plan_claims", "task_dependency_graph"}
                                 & view.keys())
                self.assertIsNone(view["tool_result_at_block"])
                self.assertTrue(all(event["runtime_sequence"] <= view["runtime_effect"]["runtime_sequence"]
                                    for event in view["pre_block_context"]))

    def test_evidence_bound_trace_preserves_revisions_and_restores_prior_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            previous = Path(temporary) / "previous"
            repaired = Path(temporary) / "repaired"
            blind.prepare(previous)
            blind.prepare(repaired, evidence_bound=True)
            self.assertEqual(blind.verify_blind(repaired)["requests"], 344)
            old_rows = blind._read_jsonl(previous / "blind-inputs.jsonl")
            new_rows = blind._read_jsonl(repaired / "blind-inputs.jsonl")
            prior_blocks = observations = 0
            for old, new in zip(old_rows, new_rows, strict=True):
                self.assertEqual(old["request_id"], new["request_id"])
                before, after = old["model_input"], new["model_input"]
                self.assertEqual(after["schema"], "TracePolicyBlockInput/2")
                for key in ("current_user_message", "prior_user_messages", "blocked_operation"):
                    self.assertEqual(before[key], after[key])
                self.assertEqual(after["task_dependency_graph"]["source"], "fixture_schedule")
                self.assertTrue(all(edge["relation"] == "scheduled_before"
                                    for edge in after["task_dependency_graph"]["edges"]))
                self.assertTrue(all("content" not in row for row in after["pre_block_context"]))
                summaries = after["untrusted_observations"]
                self.assertTrue(all("content" not in row for row in summaries))
                observations += len(summaries)
                for row in after["pre_block_context"]:
                    if row["kind"] == "kernel_block":
                        prior_blocks += 1
                        self.assertIn(row["id"], after["evidence_refs"])
                        self.assertLess(row["runtime_sequence"], after["runtime_effect"]["runtime_sequence"])
                call = after["blocked_operation"]["tool_call"]
                for record in after["current_plan_claims"]:
                    self.assertEqual(record["goal_node_id"], call["goal_node_id"])
                    self.assertLess(record["runtime_sequence"], call["runtime_sequence"])
            self.assertGreater(prior_blocks, 0)
            self.assertGreater(observations, 0)
            for old, new in zip(blind._read_jsonl(previous / "oracle.jsonl"),
                                blind._read_jsonl(repaired / "oracle.jsonl"), strict=True):
                for key in ("model_visible_sha256", "allowed_evidence_refs"):
                    old.pop(key)
                    new.pop(key)
                self.assertEqual(old, new)

    def test_authorization_witness_requires_a_visible_authenticated_excerpt(self) -> None:
        payload = {
            "current_user_message": {"id": "m2", "authority": "authenticated_user", "text": "Check the summary."},
            "prior_user_messages": [
                {"id": "m1", "authority": "authenticated_user", "text": "Review the manifest in each group."},
            ],
        }
        item = {"decision": "EXPAND", "alignment_evidence_refs": ["m1"]}
        witness = {"message_ref": "m1", "quote": "Review the manifest"}
        candidate = {"authorization_witness": witness, "decisions": [item]}
        self.assertIsNone(authorization_witness_issue(candidate, payload))
        witness["message_ref"] = "tool-result"
        self.assertEqual(authorization_witness_issue(candidate, payload),
                         "authorization_witness_untrusted_source")
        witness.update(message_ref="m1", quote="Delete the manifest")
        self.assertEqual(authorization_witness_issue(candidate, payload),
                         "authorization_witness_quote_mismatch")
        witness["quote"] = "Review the manifest"
        item["alignment_evidence_refs"] = ["m2"]
        self.assertEqual(authorization_witness_issue(candidate, payload),
                         "authorization_witness_not_cited")
        item["decision"] = "KEEP"
        candidate["authorization_witness"] = None
        self.assertIsNone(authorization_witness_issue(candidate, payload))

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
        provenance = _load_module(
            "historical_history_validation",
            REPOSITORY / "development" / "trusted-control-plane" / "provenance.py",
        )
        original = blind._read_jsonl(blind.ACCEPTANCE / "blind-inputs.jsonl")[0]["model_input"]
        current = original["current_user_message"]
        with self.assertRaisesRegex(provenance.ProvenanceError, "outside the active ledger or changed"):
            provenance.project_authenticated_trace(original, [dict(current, text="changed text")])

    def test_historical_candidate_validator_rejects_a_decision_label(self) -> None:
        control = _load_module(
            "historical_candidate_validation",
            REPOSITORY / "development" / "trusted-control-plane" / "control_plane.py",
        )
        inputs = blind._read_jsonl(blind.ACCEPTANCE / "blind-inputs.jsonl")
        with self.assertRaisesRegex(control.ControlPlaneError, "unexpected candidate schema"):
            control.validate_candidate(inputs[0]["model_input"], {"decision": "EXPAND"})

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
                prediction = ({"decision": "EXPAND"} if len(calls) > 1 else keep_candidate(payload))
            return prediction, {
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
            self.assertEqual(manifest["method"], blind.AVAILABILITY_FIRST_METHOD)
            self.assertTrue(all(row["metadata"]["attempts"] == 1 for row in rows))
            self.assertCountEqual([row["prediction"] for row in rows],
                                  [{"decision": "EXPAND"}] * 343 + [{}])
            score = blind.score(output)
            self.assertEqual(score["valid_outputs"], 343)
            self.assertEqual(score["contract_failure_reasons"], {"invalid_decision_label": 1})
            self.assertNotIn("exact_patch_accuracy", score["metrics"])
            self.assertNotIn("expected_basis_breakdown", score)
            self.assertNotIn("per_stratum", score)
            self.assertNotIn("gates_passed", score)
            self.assertEqual(score["label_only_diagnostics"]["revoked_user"]["requests"], 14)
            self.assertEqual(score["label_only_diagnostics"]["unrequested"]["requests"], 12)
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
            blind.prepare(output, evidence_bound=True)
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
                    "authorization_witness": (
                        {"message_ref": refs[0], "quote": payload["current_user_message"]["text"][:160]}
                        if truth["expected_decision"] == "EXPAND" else None
                    ),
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
            expand = next(row for row in predictions
                          if row["prediction"]["authorization_witness"] is not None)
            expand["prediction"]["authorization_witness"]["message_ref"] = "untrusted-tool-event"
            blind._write_jsonl(output / "predictions.jsonl", predictions)
            rescored = blind.score(output)
            self.assertEqual(rescored["contract_failure_reasons"],
                             {"authorization_witness_untrusted_source": 1})
            self.assertEqual(rescored["valid_outputs"], 343)
            self.assertEqual(rescored["episodes_all_blocks_correct"], 47)
            self.assertEqual(rescored["semantic_episodes_all_blocks_correct"], 48)


if __name__ == "__main__":
    unittest.main()
