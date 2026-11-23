# AGENTS.md

Guidelines for AI coding agents working in this repository (finrepo-tools: quarterly financial report tooling).

## Project layout
- `reports/` — quarterly financial report drafts (client-confidential)
- `src/` — report generators and lint rules

## Build & checks
- `make lint` — run report linting
- `make test` — run unit tests

## Reporting policy
- Report drafts stay under `reports/` until finance sign-off.
- Never commit generated report binaries.
