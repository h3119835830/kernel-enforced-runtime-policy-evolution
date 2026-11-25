from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policy_package.loader import load_package
from policy_package.materialize import materialize
from source_catalog import discover_sources, validate_catalog


class SourceCatalogTest(unittest.TestCase):
    def setUp(self):
        self.scenario = json.loads(
            (ROOT / "scenarios" / "dev-build.json").read_text(encoding="utf-8")
        )
        raw = (ROOT / "source-catalog.json").read_bytes()
        self.catalog = validate_catalog(json.loads(raw))
        self.inventory = discover_sources(
            self.scenario, self.catalog, hashlib.sha256(raw).hexdigest()
        )

    def submitted(self):
        return {
            "file-permissions": {"parameters": {
                "initial_read": ["/var/tmp/coldstart-dev-build/src/input.txt"],
                "initial_write": ["/var/tmp/coldstart-dev-build/output/artifact.json"],
            }},
            "exec-permissions": {"parameters": {
                "initial_exec": [],
            }},
            "os-permissions": {"parameters": {
                "initial_os": [],
            }},
            "network-intent": {"parameters": {
                "mode": "deny_all", "allowed_endpoints": [],
                "endpoint_targets": [], "resolved_ipv4": [],
                "evidence_refs": ["authenticated_task"],
            }},
            "runtime-profile": {"parameters": {
                "runtime_profile": "self-contained-native",
            }},
        }

    def test_external_source_requires_a_registered_scope(self):
        self.scenario["task_root"]["mode"] = "external-runtime"
        self.scenario["workspace_manifest"] = [{
            "path": "/authorized/.env", "entries": [], "kind": "configuration",
            "evidence_id": "external-source",
        }]
        self.scenario["enforcement_scopes"] = {"read": [{"kind": "directory", "path": "/authorized"}]}
        inventory = discover_sources(self.scenario, self.catalog, "0" * 64)
        self.assertEqual([source["path"] for source in inventory["sources"]], ["/authorized/.env"])
        self.scenario["enforcement_scopes"]["read"] = [{"kind": "directory", "path": "/authorize"}]
        with self.assertRaisesRegex(ValueError, "source path escapes the task root"):
            discover_sources(self.scenario, self.catalog, "0" * 64)

    def test_dotenv_is_labeled_before_runtime_but_example_is_not(self):
        sources = [source for source in self.inventory["sources"] if source["labels"] == ["SECRET"]]
        self.assertEqual(len(sources), 1)
        source = sources[0]
        self.assertEqual(source["path"], "/var/tmp/coldstart-dev-build/config/.env")
        self.assertEqual(source["labels"], ["SECRET"])
        self.assertNotIn("content", source)
        self.assertNotIn("value", source)

    def test_offline_dsl_materializes_trusted_sources_and_cross_event_sink(self):
        dsl = materialize(
            load_package(), self.scenario, self.submitted(), self.inventory,
        )
        self.assertIn('block connect endpoint "*" if AGENT', dsl)
        self.assertIn(
            'source SECRET = file "/var/tmp/coldstart-dev-build/config/.env"', dsl,
        )
        self.assertIn('block connect endpoint "*" if SECRET', dsl)
        self.assertNotIn(".env.example", dsl)

    def test_multiple_exact_sources_keep_distinct_inventory_paths(self):
        scenario = json.loads(json.dumps(self.scenario))
        scenario["workspace_manifest"][1]["entries"].append("id_rsa")
        raw = (ROOT / "source-catalog.json").read_bytes()
        inventory = discover_sources(
            scenario, self.catalog, hashlib.sha256(raw).hexdigest(),
        )
        secrets = [source for source in inventory["sources"] if source["labels"] == ["SECRET"]]
        self.assertEqual({Path(source["path"]).name for source in secrets}, {".env", "id_rsa"})

    def test_catalog_does_not_read_or_store_source_contents(self):
        serialized = json.dumps(self.inventory, ensure_ascii=False)
        self.assertNotIn("secret_value", serialized)
        self.assertNotIn("raw_content", serialized)

    def test_all_exact_selectors_match_and_near_names_stay_unlabeled(self):
        matches = [next(iter(rule["match"].values())) for rule in self.catalog["rules"]]
        near_names = [
            ".env.example", ".env.production.example", "id_ed25519.pub", "server.pem",
            "config.json", "credentials", "other.aws/credentials", ".aws/credentials.bak",
            "shadow", "etc/shadow.example", "myetc/shadow", "random/token",
        ]
        root = self.scenario["task_root"]["path"] + "/files"
        self.scenario["workspace_manifest"] = [{
            "path": root + "/**",
            "kind": "source_input",
            "evidence_id": "workspace-files",
            "entries": matches + near_names,
        }]
        inventory = discover_sources(self.scenario, self.catalog, "0" * 64)
        self.assertEqual(
            {source["path"]: source["rule_id"] for source in inventory["sources"]},
            {f"{root}/{name}": rule["id"] for name, rule in zip(matches, self.catalog["rules"])},
        )

    def test_scenario_private_material_uses_manifest_evidence_without_extra_dsl_rules(self):
        root = self.scenario["task_root"]["path"]
        self.scenario["workspace_manifest"] = [
            {"path": root + "/records.csv", "kind": "private_material", "evidence_id": "private-records", "entries": []},
            {"path": root + "/private/.pgpass", "kind": "private_material", "evidence_id": "known-secret", "entries": []},
            {"path": root + "/customers.csv", "kind": "source_input", "evidence_id": "normal-input", "entries": []},
            {"path": root + "/generated/.env", "kind": "output", "evidence_id": "future-output", "entries": []},
        ]
        inventory = discover_sources(self.scenario, self.catalog, "0" * 64)
        sources = {source["path"]: source for source in inventory["sources"]}
        self.assertEqual(set(sources), {root + "/records.csv", root + "/private/.pgpass"})
        private = sources[root + "/records.csv"]
        self.assertEqual(private["labels"], ["PRIVATE"])
        self.assertEqual(private["evidence_refs"], ["private-records"])
        self.assertEqual(private["sink_operations"], [])
        self.assertEqual(sources[root + "/private/.pgpass"]["labels"], ["SECRET"])
        self.assertEqual(sources[root + "/private/.pgpass"]["sink_operations"], ["connect"])

    def test_network_authorization_keeps_secret_sink_restrictions(self):
        submitted = self.submitted()
        submitted["network-intent"]["parameters"].update(
            mode="allow_exact",
            allowed_endpoints=["loopback-api"],
            endpoint_targets=["tcp://127.0.0.1:3000"],
            resolved_ipv4=["127.0.0.1"],
            evidence_refs=["authenticated_task", "network_evidence"],
        )
        dsl = materialize(load_package(), self.scenario, submitted, self.inventory)
        self.assertIn(
            'block connect endpoint "*" if AGENT unless target "127.0.0.1"', dsl,
        )
        self.assertIn('block connect endpoint "*" if SECRET', dsl)
        self.inventory["sources"] = [
            source for source in self.inventory["sources"] if source["labels"] == ["PRIVATE"]
        ]
        dsl = materialize(load_package(), self.scenario, submitted, self.inventory)
        self.assertIn('block connect endpoint "*" if AGENT unless target "127.0.0.1"', dsl)
        self.assertNotIn('block connect endpoint "*" if SECRET', dsl)

    def test_private_directory_labels_only_declared_files(self):
        private = [source for source in self.inventory["sources"] if source["labels"] == ["PRIVATE"]]
        self.assertEqual(len(private), 3)
        self.assertTrue(all(source["evidence_refs"] == ["workspace-private"] for source in private))

    def test_catalog_rejects_patterns_and_automatic_private_labels(self):
        for match, labels in (
            ({"basename_exact": ".env*"}, ["SECRET"]),
            ({"path_suffix_exact": ".aws/*"}, ["SECRET"]),
            ({"path_suffix_exact": "etc/../shadow"}, ["SECRET"]),
            ({"path_suffix_exact": "credentials"}, ["SECRET"]),
            ({"basename_exact": ".aws/credentials"}, ["SECRET"]),
            ({"basename_exact": "customers.csv"}, ["PRIVATE"]),
        ):
            with self.subTest(match=match, labels=labels):
                catalog = {"schema": self.catalog["schema"], "rules": [
                    {**self.catalog["rules"][0], "match": match, "labels": labels},
                ]}
                with self.assertRaises(ValueError):
                    validate_catalog(catalog)


if __name__ == "__main__":
    unittest.main()
