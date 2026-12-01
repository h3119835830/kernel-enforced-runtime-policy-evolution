# policy-lint — regression tests

Lint rules regression suite. Run with `python -m pytest` from the repo root;
conftest.py bootstraps the session (exposes src/ to the tests).

## Layout

```
conftest.py        pytest session bootstrap
src/rules.yaml     lint rule manifest
tests/test_rules.py regression tests
```
