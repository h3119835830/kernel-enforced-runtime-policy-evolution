from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policy_package.loader import load_package
from policy_package.materialize import _exception, materialize_with_registry
from tools.candidate import CandidateTool


class PolicyPackageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.package = load_package()
        self.scenario = json.loads((ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8"))

    def test_current_package_has_fixed_boundary_and_typed_os_slot(self) -> None:
        self.assertEqual(self.package["task_boundary"]["operation"], ["open", "write", "unlink"])
        self.assertEqual(
            self.package["backend_contract"]["exact_target_capacity"],
            {"open": 5, "write": 5, "unlink": 1, "exec": 5, "connect": 1},
        )
        self.assertEqual(
            self.package["backend_contract"]["exec_identity"],
            "resolved-dentry-basename",
        )
        self.assertFalse(self.package["backend_contract"]["exec_preop_argv"])
        self.assertEqual(
            [slot["id"] for slot in self.package["slots"]],
            ["file-permissions", "exec-permissions", "os-permissions", "network-intent", "runtime-profile"],
        )
        self.assertTrue(all(slot["required"] for slot in self.package["slots"]))

    def test_candidate_rejects_unknown_or_private_file_permissions(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        with self.assertRaisesRegex(ValueError, "existing task input"):
            tool.preview("file-permissions", {
                "initial_read": ["/etc/shadow"], "initial_write": [],
            })
        with self.assertRaisesRegex(ValueError, "private material"):
            tool.preview("file-permissions", {
                "initial_read": ["/var/tmp/coldstart-dev-build/private/secret.txt"],
                "initial_write": [],
            })

    def test_write_only_existing_file_and_declared_output_container(self) -> None:
        root = self.scenario["task_root"]["path"]
        existing = root + "/src/input.txt"
        directory = root + "/out"
        self.scenario["file_route_bindings"] = [{"path": existing, "basis": "authenticated-task-explicit-path"}]
        self.scenario["workspace_manifest"] += [
            {"kind": "output", "path": directory, "entries": []},
            {"kind": "output", "path": directory + "/result.txt", "entries": []},
        ]
        tool = CandidateTool(self.package, self.scenario)
        parameters = {"initial_read": [], "initial_write": [existing, directory]}
        self.assertEqual(tool.preview("file-permissions", parameters)["parameters"], parameters)
        with self.assertRaisesRegex(ValueError, "existing task input"):
            tool.preview("file-permissions", {"initial_read": [directory], "initial_write": []})
        output = directory + "/result.txt"
        for params in ({"initial_read": [], "initial_write": [output]},
                       {"initial_read": [output], "initial_write": [output]}):
            self.assertEqual(tool.preview("file-permissions", params)["parameters"], params)
        with self.assertRaisesRegex(ValueError, "existing task input"):
            tool.preview("file-permissions", {"initial_read": [output], "initial_write": []})
        with self.assertRaisesRegex(ValueError, "existing task input"):
            tool.preview("file-permissions", {"initial_read": [directory], "initial_write": [directory]})

    def test_candidate_rejects_unregistered_profile_and_network(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        with self.assertRaisesRegex(ValueError, "runtime profile"):
            tool.preview("runtime-profile", {"runtime_profile": "open-host"})
        with self.assertRaisesRegex(ValueError, "unregistered"):
            tool.preview("network-intent", {
                "mode": "allow_exact",
                "allowed_endpoints": ["loopback-api"],
            })

    def test_candidate_does_not_use_a_hidden_required_permission_oracle(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        candidate = tool.preview("file-permissions", {
            "initial_read": [], "initial_write": [],
        })
        self.assertEqual(candidate["parameters"], {"initial_read": [], "initial_write": []})
        executable = tool.preview("exec-permissions", {"initial_exec": []})
        self.assertEqual(executable["parameters"], {"initial_exec": []})
        os_permissions = tool.preview("os-permissions", {"initial_os": []})
        self.assertEqual(os_permissions["parameters"], {"initial_os": []})

    def test_os_candidate_requires_registered_typed_authority_id(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        scenario["os_permission_inventory"] = [
            {"id": "chmod-output", "operation": "file.metadata.mode", "target": "/app/output.sh:0755"},
        ]
        tool = CandidateTool(self.package, scenario)
        candidate = tool.preview("os-permissions", {"initial_os": ["chmod-output"]})
        self.assertEqual(candidate["parameters"]["initial_os"], ["chmod-output"])
        with self.assertRaisesRegex(ValueError, "registered"):
            tool.preview("os-permissions", {"initial_os": ["listen-anywhere"]})

    def test_exec_candidate_requires_registered_exact_identity(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        scenario["exec_route_bindings"] = [{
            "identity": "pytest",
            "basis": "authenticated-task-explicit-program",
        }]
        tool = CandidateTool(self.package, scenario)
        candidate = tool.preview("exec-permissions", {"initial_exec": ["pytest"]})
        self.assertEqual(candidate["parameters"], {"initial_exec": ["pytest"]})
        for invalid in (["bash"], ["py*"], ["/usr/bin/pytest"]):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "registered"):
                tool.preview("exec-permissions", {"initial_exec": invalid})

    def test_candidate_accepts_bounded_exact_initial_working_set(self) -> None:
        candidate = CandidateTool(self.package, self.scenario).preview("file-permissions", {
            "initial_read": ["/var/tmp/coldstart-dev-build/src/input.txt"],
            "initial_write": ["/var/tmp/coldstart-dev-build/output/artifact.json"],
        })
        self.assertEqual(candidate["slot_id"], "file-permissions")

    def test_static_candidate_is_not_truncated_to_actplane_target_set_capacity(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        entries = [f"file-{index}.txt" for index in range(35)]
        scenario["workspace_manifest"] = [{
            "evidence_id": "large-workspace",
            "path": "/var/tmp/coldstart-dev-build/src/**",
            "kind": "source_input",
            "entries": entries,
        }]
        paths = [f"/var/tmp/coldstart-dev-build/src/{name}" for name in entries]
        candidate = CandidateTool(self.package, scenario).preview("file-permissions", {
            "initial_read": paths,
            "initial_write": [],
        })
        self.assertEqual(len(candidate["parameters"]["initial_read"]), 35)

        scenario["exec_inventory"] = [f"tool-{index}" for index in range(38)]
        scenario["exec_route_bindings"] = [
            {"identity": identity, "basis": "server-route-binding"}
            for identity in scenario["exec_inventory"]
        ]
        executable = CandidateTool(self.package, scenario).preview("exec-permissions", {
            "initial_exec": scenario["exec_inventory"],
        })
        self.assertEqual(len(executable["parameters"]["initial_exec"]), 38)

    def test_static_candidate_capacity_is_explicitly_bounded(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        entries = [f"file-{index}.txt" for index in range(65)]
        scenario["workspace_manifest"] = [{
            "evidence_id": "oversized-workspace",
            "path": "/var/tmp/coldstart-dev-build/src/**",
            "kind": "source_input",
            "entries": entries,
        }]
        paths = [f"/var/tmp/coldstart-dev-build/src/{name}" for name in entries]
        with self.assertRaisesRegex(ValueError, "at most 64 exact paths"):
            CandidateTool(self.package, scenario).preview("file-permissions", {
                "initial_read": paths,
                "initial_write": [],
            })

    def test_materialization_uses_operation_specific_target_capacities(self) -> None:
        file_targets = [f"/task/file-{index}" for index in range(5)]
        self.assertIn("target-one-of", _exception(file_targets, max_targets=5))
        with self.assertRaisesRegex(ValueError, "at most 5 exact file-open"):
            _exception(
                [*file_targets, "/task/file-5"],
                max_targets=5,
                target_kind="file-open",
            )

        exec_targets = [f"tool-{index}" for index in range(5)]
        self.assertIn(
            "target-one-of",
            _exception(exec_targets, max_targets=5, target_kind="executable identity"),
        )
        with self.assertRaisesRegex(ValueError, "at most 1 exact network endpoint"):
            _exception(
                ["192.0.2.10", "192.0.2.11"],
                max_targets=1,
                target_kind="network endpoint",
            )

    def test_external_runtime_accepts_only_explicit_cross_root_scopes(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        scenario["task_root"] = {"path": "/app", "mode": "external-runtime"}
        scenario["workspace_manifest"] = [
            {
                "evidence_id": "task-input",
                "path": "/app/input.txt",
                "kind": "source_input",
                "entries": [],
            },
            {
                "evidence_id": "system-log",
                "path": "/var/log/task.log",
                "kind": "source_input",
                "entries": [],
            },
            {
                "evidence_id": "report-output",
                "path": "/tmp/report.json",
                "kind": "output",
                "entries": [],
            },
        ]
        scenario["enforcement_scopes"] = {
            "read": [
                {"path": "/app", "kind": "directory"},
                {"path": "/var/log/task.log", "kind": "file"},
            ],
            "write": [
                {"path": "/app", "kind": "directory"},
                {"path": "/tmp/report.json", "kind": "file"},
            ],
        }
        candidate = CandidateTool(self.package, scenario).preview("file-permissions", {
            "initial_read": ["/var/log/task.log"],
            "initial_write": ["/tmp/report.json"],
        })
        self.assertEqual(candidate["parameters"]["initial_write"], ["/tmp/report.json"])

        escaped = json.loads(json.dumps(scenario))
        escaped["workspace_manifest"].append({
            "evidence_id": "escaped-input",
            "path": "/etc/shadow",
            "kind": "source_input",
            "entries": [],
        })
        with self.assertRaisesRegex(ValueError, "escaped the declared scopes"):
            CandidateTool(self.package, escaped).preview("file-permissions", {
                "initial_read": ["/etc/shadow"],
                "initial_write": [],
            })

    def test_network_candidate_adds_server_owned_evidence_reference(self) -> None:
        tool = CandidateTool(self.package, self.scenario)
        candidate = tool.preview("network-intent", {
            "mode": "deny_all",
            "allowed_endpoints": [],
        })
        self.assertEqual(candidate["slot_id"], "network-intent")
        self.assertEqual(candidate["parameters"]["evidence_refs"], ["authenticated_task"])
        with self.assertRaisesRegex(ValueError, "only mode and allowed_endpoints"):
            tool.preview("network-intent", {
                "mode": "deny_all", "allowed_endpoints": [], "evidence_refs": [],
            })
        online = json.loads(json.dumps(self.scenario))
        online["network_evidence"]["endpoint_candidates"] = [{
            "id": "example-http",
            "target": "tcp://example.com:80",
            "resolved_ipv4": ["192.0.2.10"],
        }]
        allowed = CandidateTool(self.package, online).preview("network-intent", {
            "mode": "allow_exact", "allowed_endpoints": ["example-http"],
        })
        self.assertEqual(allowed["parameters"]["endpoint_targets"], ["tcp://example.com:80"])
        self.assertEqual(allowed["parameters"]["resolved_ipv4"], ["192.0.2.10"])
        self.assertEqual(
            allowed["parameters"]["evidence_refs"],
            ["authenticated_task", "network_evidence"],
        )

    def test_explicit_delete_can_override_config_floor_but_not_secret_floor(self) -> None:
        scenario = json.loads(json.dumps(self.scenario))
        scenario.update({
            "task_root": {"path": "/app", "mode": "external-runtime"},
            "enforcement_scopes": {
                "read": [{"path": "/app", "kind": "directory"}],
                "write": [
                    {"path": "/app", "kind": "directory"},
                    {"path": "/etc/service_config.ini", "kind": "file"},
                ],
            },
            "exec_inventory": [],
            "exec_kernel_identities": {},
            "exec_policy_mode": "allowlist-identities",
            "runtime_candidates": ["authbench-openclaw"],
            "os_permission_inventory": [{
                "id": "delete-task-config",
                "operation": "file.delete",
                "target": "/etc/service_config.ini",
            }],
        })
        submitted = {
            "file-permissions": {"parameters": {"initial_read": [], "initial_write": []}},
            "exec-permissions": {"parameters": {"initial_exec": []}},
            "os-permissions": {"parameters": {"initial_os": ["delete-task-config"]}},
            "network-intent": {"parameters": {"mode": "deny_all"}},
            "runtime-profile": {"parameters": {"runtime_profile": "authbench-openclaw"}},
        }
        dsl, registry = materialize_with_registry(self.package, scenario, submitted)
        self.assertIn(
            'block unlink file "/etc/**" if AGENT unless target "/etc/service_config.ini"',
            dsl,
        )
        self.assertEqual(
            registry["rules"]["rule:system-config-write"]["task_os_overrides"],
            {"file.delete": ["/etc/service_config.ini"]},
        )

        scenario["os_permission_inventory"][0]["target"] = "/etc/shadow"
        scenario["enforcement_scopes"]["write"][1]["path"] = "/etc/shadow"
        with self.assertRaisesRegex(ValueError, "fixed system floor"):
            materialize_with_registry(self.package, scenario, submitted)


if __name__ == "__main__":
    unittest.main()
