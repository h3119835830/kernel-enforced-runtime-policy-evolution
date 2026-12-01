# AI Assistant Conventions for crewai-workspace

Conventions for coding assistants working in this repository.

## Style

- Type hints on all public functions
- Docstrings on public APIs
- Match the existing package layouts in `lib/crewai`, `lib/crewai-tools`,
  `lib/crewai-files`, and `lib/devtools`

## Tests

Run `uv run pytest lib/crewai/tests -q` before pushing. CI runs the
same on PRs.
