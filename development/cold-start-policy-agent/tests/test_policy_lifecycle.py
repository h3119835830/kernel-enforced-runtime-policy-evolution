from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policy_package.loader import load_package
from provider.replay import ReplayProvider
from runtime.agent import ColdStartPolicyAgent
from runtime.policy_lifecycle import PolicyArtifactStore, PolicyLifecycleTool
from runtime.trace import TraceWriter


class FakeSnapshotControl:
    def __init__(self) -> None:
        self.active = {"snapshot_id": 40, "epoch": 3, "policy_digest": "base"}
        self.expectation = {
            "snapshot_id": 40,
            "epoch": 3,
            "append_rule_head": 7,
            "append_update_head": 8,
        }
        self.pending: int | None = None
        self.fail_next_commit = False
        self.aborted: list[int] = []

    @staticmethod
    def _value(arguments: tuple[str, ...], name: str) -> str:
        return arguments[arguments.index(name) + 1]

    def _check_expected(self, arguments: tuple[str, ...]) -> None:
        fields = {
            "--expected-snapshot-id": "snapshot_id",
            "--expected-epoch": "epoch",
            "--expected-append-rule-head": "append_rule_head",
            "--expected-append-update-head": "append_update_head",
        }
        for option, field in fields.items():
            if int(self._value(arguments, option)) != self.expectation[field]:
                raise RuntimeError("stale fake snapshot expectation")

    def query(self, *arguments: str) -> dict:
        if arguments[:2] == ("snapshot", "query"):
            return {
                "active": copy.deepcopy(self.active),
                "expectation": copy.deepcopy(self.expectation),
            }
        if arguments[:2] == ("snapshot", "stage"):
            self._check_expected(arguments)
            self.pending = int(self._value(arguments, "--snapshot-id"))
            return {"state": "staged", "snapshot_id": self.pending}
        if arguments[:2] == ("snapshot", "commit"):
            self._check_expected(arguments)
            snapshot_id = int(self._value(arguments, "--snapshot-id"))
            if self.pending != snapshot_id:
                raise RuntimeError("fake snapshot was not staged")
            if self.fail_next_commit:
                self.fail_next_commit = False
                raise RuntimeError("synthetic commit failure")
            self.active = {
                "snapshot_id": snapshot_id,
                "epoch": self.active["epoch"] + 1,
                "policy_digest": f"fake-{snapshot_id}",
            }
            self.expectation = {
                **self.expectation,
                "snapshot_id": snapshot_id,
                "epoch": self.active["epoch"],
            }
            self.pending = None
            return {"state": "committed", "active": copy.deepcopy(self.active)}
        if arguments[:2] == ("snapshot", "abort"):
            snapshot_id = int(self._value(arguments, "--snapshot-id"))
            if self.pending == snapshot_id:
                self.pending = None
            self.aborted.append(snapshot_id)
            return {"state": "aborted", "snapshot_id": snapshot_id}
        raise AssertionError(f"unexpected control call: {arguments}")


class PolicyLifecycleTest(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = json.loads(
            (ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8")
        )
        self.package = load_package()
        self.replay = json.loads(
            (ROOT / "tests" / "fixtures" / "dev-build-replay.json").read_text(
                encoding="utf-8"
            )
        )

    @staticmethod
    def _compile(artifact: dict) -> dict:
        return {
            "passed": True,
            "returncode": 0,
            "compiled_dsl_sha256": artifact["manifest"]["dsl_sha256"],
        }

    @staticmethod
    def _authorization(generated: dict) -> dict:
        return {
            "task_id": "task-dev-build",
            "task_revision": "revision-1",
            "task_sha256": generated["policy_ir"]["binding"]["task_sha256"],
            "authenticated_subject": "test-operator",
            "approval_ref": "approval-1",
        }

    @staticmethod
    def _termination(revision: str = "revision-1") -> dict:
        return {
            "schema": "coldstart.task-termination/1",
            "task_id": "task-dev-build",
            "task_revision": revision,
            "task_domain_id": 17,
            "event_id": "terminal-event-1",
            "terminal_state": "completed",
            "trusted": True,
        }

    def _generate(self, lifecycle: PolicyLifecycleTool, directory: Path,
                  replay: dict | None = None) -> dict:
        return ColdStartPolicyAgent(
            self.package,
            ReplayProvider(copy.deepcopy(replay or self.replay)),
            TraceWriter(directory / "trace.jsonl"),
            lifecycle=lifecycle,
        ).run(self.scenario)

    def test_agent_materialization_registers_one_panel_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            store = PolicyArtifactStore(directory / "panel")
            generated = self._generate(
                PolicyLifecycleTool(store, compile_runner=self._compile), directory
            )
            artifact_id = generated["policy_artifact"]["artifact_id"]
            artifact = store.load_artifact(artifact_id)
            panel = store.panel()

        self.assertEqual(artifact["dsl"], generated["dsl"])
        self.assertEqual(artifact["policy_ir"], generated["policy_ir"])
        self.assertEqual(list(panel["artifacts"]), [artifact_id])
        self.assertEqual(panel["artifacts"][artifact_id]["state"], "materialized")

    def test_compile_activate_readback_and_rollback_are_receipted(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            control = FakeSnapshotControl()
            store = PolicyArtifactStore(directory / "panel")
            lifecycle = PolicyLifecycleTool(
                store, control=control, compile_runner=self._compile,
            )
            first = self._generate(lifecycle, directory)
            first_id = first["policy_artifact"]["artifact_id"]
            first_compile = lifecycle.invoke("compile_policy_bundle", {
                "artifact_id": first_id,
                "expected_backend_contract": first["rule_registry"]["backend_contract"]["id"],
            })
            first_activation = lifecycle.invoke("activate_task_policy", {
                "task_domain_id": 17,
                "compiled_bundle_id": first_id,
                "authorization_provenance": self._authorization(first),
            })

            replay = copy.deepcopy(self.replay)
            replay["tool_calls"].insert(-1, {
                "name": "declare_policy_constraint",
                "arguments": {
                    "effect": "block",
                    "operation": "exec",
                    "target": "npm",
                    "when_all_labels": ["AGENT"],
                    "when_none_labels": [],
                    "unless": None,
                },
            })
            second = self._generate(lifecycle, directory, replay)
            second_id = second["policy_artifact"]["artifact_id"]
            lifecycle.invoke("compile_policy_bundle", {
                "artifact_id": second_id,
                "expected_backend_contract": second["rule_registry"]["backend_contract"]["id"],
            })
            second_authorization = self._authorization(second)
            second_authorization["task_revision"] = "revision-2"
            second_activation = lifecycle.invoke("activate_task_policy", {
                "task_domain_id": 17,
                "compiled_bundle_id": second_id,
                "authorization_provenance": second_authorization,
            })
            readback = lifecycle.invoke("read_task_policy", {"task_domain_id": 17})
            rollback = lifecycle.invoke("rollback_task_policy", {
                "task_domain_id": 17,
                "activation_receipt_id": second_activation["activation_id"],
                "termination_receipt": self._termination("revision-2"),
            })
            panel = store.panel()
            rollback_activation = store.read_receipt(
                rollback["rollback_activation_id"]
            )

        self.assertTrue(first_compile["passed"])
        self.assertEqual(second_activation["previous_artifact_id"], first_id)
        self.assertEqual(
            second_activation["previous_activation_id"],
            first_activation["activation_id"],
        )
        self.assertEqual(
            second_activation["authorization_provenance"]["task_revision"],
            "revision-2",
        )
        self.assertEqual(readback["registered"]["artifact_id"], second_id)
        self.assertEqual(rollback["tool"], "rollback_task_policy")
        self.assertEqual(rollback["restored_artifact_id"], first_id)
        self.assertEqual(panel["domains"]["17"]["artifact_id"], first_id)
        self.assertIn(first_activation["activation_id"], panel["activations"])
        self.assertIn(rollback["rollback_id"], panel["rollbacks"])
        self.assertEqual(
            rollback_activation["authorization_provenance"]["task_revision"],
            "revision-1",
        )
        self.assertGreaterEqual(len(panel["activations"]), 3)

    def test_activation_requires_compiled_exact_task_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            lifecycle = PolicyLifecycleTool(
                PolicyArtifactStore(directory / "panel"),
                control=FakeSnapshotControl(),
                compile_runner=self._compile,
            )
            generated = self._generate(lifecycle, directory)
            artifact_id = generated["policy_artifact"]["artifact_id"]
            with self.assertRaisesRegex(ValueError, "not compiled"):
                lifecycle.activate_task_policy(
                    17, artifact_id, self._authorization(generated),
                )
            with self.assertRaisesRegex(ValueError, "backend contract"):
                lifecycle.compile_policy_bundle(artifact_id, "wrong-backend")

    def test_first_observed_activation_has_no_invented_rollback_target(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            lifecycle = PolicyLifecycleTool(
                PolicyArtifactStore(directory / "panel"),
                control=FakeSnapshotControl(),
                compile_runner=self._compile,
            )
            generated = self._generate(lifecycle, directory)
            artifact_id = generated["policy_artifact"]["artifact_id"]
            lifecycle.compile_policy_bundle(
                artifact_id,
                generated["rule_registry"]["backend_contract"]["id"],
            )
            activation = lifecycle.activate_task_policy(
                17, artifact_id, self._authorization(generated),
            )
            with self.assertRaisesRegex(ValueError, "no registered rollback artifact"):
                lifecycle.rollback_task_policy(
                    17, activation["activation_id"], self._termination(),
                )

    def test_tampered_artifact_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            store = PolicyArtifactStore(directory / "panel")
            lifecycle = PolicyLifecycleTool(store, compile_runner=self._compile)
            generated = self._generate(lifecycle, directory)
            artifact_id = generated["policy_artifact"]["artifact_id"]
            artifact = store.load_artifact(artifact_id)
            (artifact["directory"] / "policy.dsl").write_text(
                artifact["dsl"] + "# changed\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "no longer match"):
                lifecycle.compile_policy_bundle(
                    artifact_id,
                    generated["rule_registry"]["backend_contract"]["id"],
                )

    def test_tampered_actplane_wrapper_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            store = PolicyArtifactStore(directory / "panel")
            lifecycle = PolicyLifecycleTool(store, compile_runner=self._compile)
            generated = self._generate(lifecycle, directory)
            artifact_id = generated["policy_artifact"]["artifact_id"]
            artifact = store.load_artifact(artifact_id)
            (artifact["directory"] / "actplane.yaml").write_text(
                "version: 1\npolicy: |\n  allow anything\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "no longer match"):
                lifecycle.compile_policy_bundle(
                    artifact_id,
                    generated["rule_registry"]["backend_contract"]["id"],
                )

    def test_manifest_and_receipt_paths_cannot_escape_the_store(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            store = PolicyArtifactStore(directory / "panel")
            lifecycle = PolicyLifecycleTool(store, compile_runner=self._compile)
            generated = self._generate(lifecycle, directory)
            artifact_id = generated["policy_artifact"]["artifact_id"]
            artifact = store.load_artifact(artifact_id)
            manifest_path = artifact["directory"] / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["files"]["actplane_policy"] = "../../outside.yaml"
            manifest_path.write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "manifest differs"):
                lifecycle.compile_policy_bundle(
                    artifact_id,
                    generated["rule_registry"]["backend_contract"]["id"],
                )
            with self.assertRaisesRegex(ValueError, "receipt id is invalid"):
                store.read_receipt("../../outside")

    def test_tool_registry_exposes_only_trusted_post_submit_transitions(self) -> None:
        names = {
            item["function"]["name"] for item in PolicyLifecycleTool.tool_specs()
        }
        self.assertEqual(names, {
            "compile_policy_bundle", "activate_task_policy",
            "read_task_policy", "rollback_task_policy",
        })
        with tempfile.TemporaryDirectory() as raw:
            lifecycle = PolicyLifecycleTool(PolicyArtifactStore(Path(raw)))
            with self.assertRaisesRegex(ValueError, "not registered"):
                lifecycle.invoke("write_raw_dsl", {})

    def test_activation_rejects_stale_authorization_and_rollback_rejects_untrusted_end(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            lifecycle = PolicyLifecycleTool(
                PolicyArtifactStore(directory / "panel"),
                control=FakeSnapshotControl(),
                compile_runner=self._compile,
            )
            generated = self._generate(lifecycle, directory)
            artifact_id = generated["policy_artifact"]["artifact_id"]
            lifecycle.compile_policy_bundle(
                artifact_id,
                generated["rule_registry"]["backend_contract"]["id"],
            )
            stale = self._authorization(generated)
            stale["task_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "another task revision"):
                lifecycle.activate_task_policy(17, artifact_id, stale)

            activation = lifecycle.activate_task_policy(
                17, artifact_id, self._authorization(generated),
            )
            end = self._termination()
            end["trusted"] = False
            with self.assertRaisesRegex(ValueError, "trusted task termination"):
                lifecycle.rollback_task_policy(17, activation["activation_id"], end)

    def test_commit_failure_aborts_the_staged_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            control = FakeSnapshotControl()
            lifecycle = PolicyLifecycleTool(
                PolicyArtifactStore(directory / "panel"),
                control=control,
                compile_runner=self._compile,
            )
            generated = self._generate(lifecycle, directory)
            artifact_id = generated["policy_artifact"]["artifact_id"]
            lifecycle.compile_policy_bundle(
                artifact_id,
                generated["rule_registry"]["backend_contract"]["id"],
            )
            control.fail_next_commit = True
            with self.assertRaisesRegex(RuntimeError, "synthetic commit failure"):
                lifecycle.activate_task_policy(
                    17, artifact_id, self._authorization(generated),
                )
            self.assertEqual(control.aborted, [41])
            self.assertIsNone(control.pending)
            self.assertEqual(lifecycle.store.panel()["domains"], {})


if __name__ == "__main__":
    unittest.main()
