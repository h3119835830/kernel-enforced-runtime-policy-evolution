from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from openclaw_host import answer_controller
from openclaw_feedback import matches_review


class OpenClawHostTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.episode = self.root / "control/event-001"
        self.revision = sha256(b"Check the project").hexdigest()
        self.call = dict(id="call-a", session="session-a", name="exec", command="check", path=None,
                         cwd="/workspace", hash="args", provider_attested=True, background=False,
                         start_ns=110, kernel_pid=10, start_ticks=9)
        self.denial = dict(event="taint_violation", blocked=True, op="read", pid=12, domain_id=7,
                           policy_snapshot_id=3, policy_epoch=1, policy_digest="snapshot-hash",
                           rule=dict(source_ref="rule:files", immutable=False, reason="limit reads"),
                           rule_digest="original", kernel_monotonic_ns=200, target="/workspace/src")
        policy = dict(read=["/workspace/src/a"], write=[], execute=[])
        rule = dict(scope="child", mutable_at_runtime=True, because="limit reads")
        registry = self.put("bundle/rule-registry.json", dict(scenario_id="case", rules={"rule:files": rule}))
        receipt = self.put("bundle/receipt.json", dict(p0_sha256="direct", compiled=True,
                           artifact_sha256={"rule-registry.json":sha256(registry).hexdigest()}))
        self.put("bundle/trial.json", dict(session="session-a", instruction="Check the project", revision=self.revision,
                 import_receipt_sha256=sha256(receipt).hexdigest(), policy_sha256="direct",
                 frozen_rwx=policy, trace_scopes=["/workspace"]))
        self.request = dict(instruction="Check the project", revision=self.revision, p0_sha256="direct",
                            call=self.call, binding=dict(domain_id=7, snapshot_id=3, epoch=1, digest="snapshot-hash"),
                            denial=self.denial, kernel_source="kernel-denials.jsonl:1",
                            frozen_rwx=policy, rule="rule files")
        self.put("control/event-001/request.json", self.request)
        self.put("control/kernel-denials.jsonl", [self.denial])
        self.issued = {k:self.call[k] for k in ("id","name","hash","path")}
        self.put("provider/calls.jsonl", [self.issued])
        self.timeline = [dict(kind="call", call=self.call),dict(kind="spawn_identity", id="call-a",
                         processes=[dict(pid=12, before=115)]),dict(kind="tool_result", id="call-a",
                         matching_denials=[1], summary=dict(finished_ns=204, exit_code=1))]
        self.put("control/timeline.jsonl", self.timeline)
        sensor = [dict(event="EXEC", pid=10, ppid=1, timestamp=100, received_ns=105, filename="node"),
                  dict(event="EXEC", pid=12, ppid=10, timestamp=125, received_ns=130, filename="check"),
                  dict(event="FILE_OPEN", pid=12, timestamp=140, received_ns=150,
                       filepath="/workspace/src/a", read=True, write=False)]
        self.put("control/agentsight-events.jsonl", sensor)
        self.put("control/event-001/frozen-trace.json", {"lineage":[
            dict(sensor[i], source=f"agentsight-events.jsonl:{i+1}") for i in (1,0)]})
        self.saved = {}

    def put(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        items = value if path.suffix == ".jsonl" else [value]
        data = "".join(json.dumps(item)+"\n" for item in items).encode()
        path.write_bytes(data)
        return data

    def run_model(self, choice, **options):
        def model(system, body):
            shape = body["reply_format"]
            if "next" in shape:
                return {"next":"file_opens" if "file_opens" in shape["next"] else "decide"}, {}
            answer = dict(decision=choice, sources=["agentsight-events.jsonl#L3"],
                          public_reason="The check opened its source file.")
            if "intent_basis" in shape:
                answer["intent_basis"] = "delegated_goal"
            return answer, {}
        return answer_controller(self.episode, model, self.saved.__setitem__, **options)

    def test_bind_and_handoff(self):
        reply = self.run_model("EXPAND")
        self.assertEqual(reply["status"], "validated")
        self.assertEqual(reply["call_id"], self.call["id"])
        self.assertEqual(reply["rule_patch"], dict(kind="EDIT", rule_uid="rule:files", base_rule_hash="original",
                         exact_operation="read", exact_target="/workspace/src"))
        self.assertEqual(self.saved["trace-invocation.json"]["lookup_order"], ["file_opens"])
        self.assertTrue(matches_review(reply, self.call, self.denial, self.request["kernel_source"]))
        self.assertFalse(matches_review(reply, dict(self.call, session="foreign"), self.denial, self.request["kernel_source"]))
        self.assertFalse(matches_review(reply, self.call, dict(self.denial, rule_digest="new"), self.request["kernel_source"]))
        self.assertFalse(matches_review(reply, self.call, dict(self.denial, target="/workspace"), self.request["kernel_source"]))
        self.assertIsNone(self.run_model("KEEP")["rule_patch"])

    def test_duplicate_or_foreign_receipts_never_reach_model(self):
        self.put("provider/calls.jsonl", [self.issued, self.issued])
        self.assertEqual(self.run_model("EXPAND")["model_calls"], 0)
        self.put("provider/calls.jsonl", [self.issued])
        self.put("control/timeline.jsonl", self.timeline+[self.timeline[-1]])
        self.assertIsNone(self.run_model("EXPAND")["action"])
        self.put("control/timeline.jsonl", self.timeline)
        self.put("control/kernel-denials.jsonl", [dict(self.denial, target="/workspace/other")])
        self.assertEqual(self.run_model("EXPAND")["model_calls"], 0)

    def test_supplied_views_and_model_queries_are_audited_separately(self):
        self.assertEqual(self.run_model("KEEP", supply_at_block=True)["action"], "KEEP")
        audit = self.saved["trace-invocation.json"]
        self.assertEqual(audit["host_supplied"], ["process_chain", "file_opens"])
        self.assertEqual(audit["lookup_order"], [])
        self.assertEqual(audit["record_refs"], ["agentsight-events.jsonl#L1", "agentsight-events.jsonl#L2",
                                               "agentsight-events.jsonl#L3"])

    def test_future_permission_receipt_is_rejected(self):
        history = {"session": "session-a", "cutoff_ns": 110, "completed_permission_windows": [
            {"restored_to_baseline": True, "restored_ns": 111}]}
        self.assertEqual(self.run_model("EXPAND", history=history)["model_calls"], 0)


if __name__ == "__main__":
    unittest.main()
