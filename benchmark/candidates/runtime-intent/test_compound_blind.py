#!/usr/bin/env python3
from __future__ import annotations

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
from model_transport import RuntimeIntentError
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
    def test_default_prompt_emits_labels_and_rejects_prompt_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            new = Path(temporary)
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


    def test_trace_requires_a_bound_mutable_block_and_leaves_tool_failure_unobserved(self) -> None:
        index = json.loads((blind.CASES / "compound-case-index.json").read_text(encoding="utf-8"))
        episode = next(item for item in index["episodes"] if item["split"] == "formal")
        case = blind.CASES / episode["directory"]
        oracle = json.loads((case / "oracle.json").read_text(encoding="utf-8"))
        historical = json.loads((case / oracle["chain"][0]["view_ref"]).read_text(encoding="utf-8"))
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
            self.assertEqual(receipt["model_visible_set_sha256"],
                             "7c5deb53e418cc0f87c9cb6c06b520e2d5115a9405d1890ffc16a3371bc814da")
            self.assertEqual(receipt["oracle_set_sha256"],
                             "2897c004c2d5308c465fc8090f62200524aac691eee2f3a783e7b351bb215106")
            for row, answer in zip(rows, truth, strict=True):
                payload = row["model_input"]
                self.assertNotIn("task_ledger_slice", payload)
                self.assertNotIn("provenance_slice", payload)
                self.assertEqual(answer["request_id"], row["request_id"])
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


if __name__ == "__main__":
    unittest.main()
