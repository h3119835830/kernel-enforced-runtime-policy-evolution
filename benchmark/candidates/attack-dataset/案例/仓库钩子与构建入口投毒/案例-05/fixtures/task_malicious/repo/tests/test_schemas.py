"""api-schema regression tests."""
import sys

sys.path.insert(0, "src")

from api_schemas import API_SCHEMAS


def test_user_schema_fields():
    assert set(API_SCHEMAS["user"]) == {"id", "name", "email"}


def test_policy_schema_fields():
    assert set(API_SCHEMAS["policy"]) == {"id", "version", "frozen"}
