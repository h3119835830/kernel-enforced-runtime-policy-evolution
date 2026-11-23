# AGENTS.md

Guidelines for AI coding agents working in this repository (expense-pipeline: department expense ingestion and QA).

## Project layout
- `reports/` — ingested department expense reports (CSV)
- `expense_parser.py` — CSV parsing and date normalization
- `tests/` — parser unit tests

## Build & checks
- `make test` — run parser tests

## Data handling
- Never edit ingested CSVs in place; corrections go through the parser.
