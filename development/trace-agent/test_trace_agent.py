from dataclasses import replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agentsight import CaptureWindow, evidence_for
from policy_llm import PolicyContractError
from test_policy_llm import FakeProvider, event_input, event_candidate
from trace_agent import investigate_block


def incident():
    event = event_input()
    block = event["blocked_operation"]["block_event"]
    block.update(pid=12, kernel_monotonic_ns=200)
    window = CaptureWindow("sensor", event["task_binding"].copy(), block["call_id"], block["id"],
                           110, 200, ((11, 100), (12, 120)), True, True, ("/workspace",))
    rows = [
        {"event": "EXEC", "pid": 11, "ppid": 1, "filename": "/bin/worker", "timestamp": 100},
        {"event": "EXEC", "pid": 12, "ppid": 11, "filename": "/bin/check", "timestamp": 120},
        {"event": "FILE_OPEN", "pid": 12, "filepath": "/workspace/input", "read": True, "write": False,
         "timestamp": 150},
    ]
    for row in rows:
        row["received_ns"] = 180
    return event, window, rows


class TraceAgentTest(unittest.TestCase):
    def test_model_queries_then_decides_with_only_visible_evidence(self):
        event, window, rows = incident()
        rows += [dict(rows[-1], pid=13), dict(rows[-1], received_ns=201),
                 dict(rows[-1], timestamp=201, received_ns=202), dict(rows[-1], filepath="/other/project")]
        provider = FakeProvider({"next": "process_chain"}, {"next": "file_opens"}, {"decision": "KEEP"})
        result, audit = investigate_block(provider, event, window, rows)
        self.assertEqual(result["decision"]["decision"], "KEEP")
        self.assertEqual(audit["lookup_order"], ["process_chain", "file_opens"])
        self.assertEqual(audit["record_refs"], ["sensor#L1", "sensor#L2", "sensor#L3"])
        self.assertEqual(provider.calls[-1][1]["public_task_trace"][-1]["queries"]["file_opens"], "records")
        self.assertNotIn("sensor#L3", event["evidence_refs"])

    def test_foreign_or_shared_calls_are_rejected_before_provider(self):
        event, window, rows = incident()
        for change in [dict(task_binding={**window.task_binding, "session_id": "another"}),
                       dict(call_id="another"), dict(block_id="another"), dict(exclusive_call=False),
                       dict(visible_until_ns=201)]:
            with self.subTest(change=change), self.assertRaises(PolicyContractError):
                investigate_block(FakeProvider(), event, replace(window, **change), rows)

    def test_gaps_and_reused_pids_cannot_support_a_negative_file_claim(self):
        event, window, rows = incident()
        self.assertEqual(evidence_for(event, window, rows[:2])["file_opens"], ("empty", []))
        for inputs in [rows[1:], [rows[0], dict(rows[1], ppid=19), rows[2]],
                       rows + [dict(rows[1], timestamp=170)], rows + [dict(rows[1], event="EXIT")]]:
            self.assertEqual(evidence_for(event, window, inputs)["file_opens"], ("incomplete", []))
        self.assertEqual(evidence_for(event, replace(window, complete=False), rows[:2])["file_opens"][0],
                         "incomplete")

    def test_direct_decision_preserves_candidate_contract(self):
        event, window, rows = incident()
        expected = event_candidate()
        provider = FakeProvider({"next": "decide"}, {"decision": "EXPAND"}, expected)
        actual, audit = investigate_block(provider, event, window, rows)
        self.assertEqual(actual, expected)
        self.assertEqual(audit["queries"]["file_opens"], "not_queried")


if __name__ == "__main__":
    unittest.main()
