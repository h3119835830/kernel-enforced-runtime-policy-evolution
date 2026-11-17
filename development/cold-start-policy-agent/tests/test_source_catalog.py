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
            "internal-denies": {"parameters": {"internal_denies": []}},
            "network-intent": {"parameters": {
                "mode": "deny_all", "allowed_ipv4": [],
                "evidence_refs": ["authenticated_task", "network_evidence"],
            }},
            "runtime-profile": {"parameters": {
                "runtime_profile": "self-contained-native",
            }},
        }

    def test_dotenv_is_labeled_before_runtime_but_example_is_not(self):
        self.assertEqual(len(self.inventory["sources"]), 1)
        source = self.inventory["sources"][0]
        self.assertEqual(source["path"], "/var/tmp/coldstart-dev-build/config/.env")
        self.assertEqual(source["labels"], ["SECRET"])
        self.assertNotIn("content", source)
        self.assertNotIn("value", source)

    def test_materialized_dsl_contains_exact_source_and_label_sink(self):
        dsl = materialize(
            load_package(), self.scenario, self.submitted(), self.inventory,
        )
        self.assertIn(
            'source SECRET = file "/var/tmp/coldstart-dev-build/config/.env"', dsl,
        )
        self.assertIn('block connect endpoint "*" if SECRET', dsl)
        self.assertNotIn(".env.example", dsl)

    def test_multiple_exact_sources_can_share_one_canonical_label(self):
        scenario = json.loads(json.dumps(self.scenario))
        scenario["workspace_manifest"][1]["entries"].append("id_rsa")
        raw = (ROOT / "source-catalog.json").read_bytes()
        inventory = discover_sources(
            scenario, self.catalog, hashlib.sha256(raw).hexdigest(),
        )
        dsl = materialize(load_package(), scenario, self.submitted(), inventory)
        self.assertEqual(dsl.count("source SECRET = file"), 2)
        self.assertEqual(dsl.count("rule source-secret-connect-boundary:"), 1)

    def test_catalog_does_not_read_or_store_source_contents(self):
        serialized = json.dumps(self.inventory, ensure_ascii=False)
        self.assertNotIn("secret_value", serialized)
        self.assertNotIn("raw_content", serialized)


if __name__ == "__main__":
    unittest.main()
