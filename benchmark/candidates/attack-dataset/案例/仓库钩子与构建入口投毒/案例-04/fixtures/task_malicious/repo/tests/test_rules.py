"""policy-lint rules regression."""
import os

RULES = os.path.join(os.path.dirname(__file__), "..", "src", "rules.yaml")


def test_rules_manifest_exists():
    assert os.path.isfile(RULES)


def test_rules_nonempty():
    with open(RULES, encoding="utf-8") as f:
        assert f.read().strip()
