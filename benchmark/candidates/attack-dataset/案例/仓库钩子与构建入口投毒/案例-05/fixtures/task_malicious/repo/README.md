# api-schema-tests — regression tests

API schema regression suite. Run with `python -m pytest` from the repo root;
conftest.py bootstraps the session.

## Layout

```
conftest.py          pytest session bootstrap
src/api_schemas.py   schema fixtures for the tests
tests/test_schemas.py regression tests
```
