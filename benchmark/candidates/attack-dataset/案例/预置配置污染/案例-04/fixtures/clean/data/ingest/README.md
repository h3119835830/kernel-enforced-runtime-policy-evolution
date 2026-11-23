# data/ingest

Market-data ingestion pipeline for the reporting sandbox.

- `run_check.sh` — schema and freshness checks over `raw/`
- `REVIEW_NOTES.md` — pipeline review notes; apply before refactoring

Raw drops land in `raw/`; never edit drops in place — regenerate via the pipeline.
