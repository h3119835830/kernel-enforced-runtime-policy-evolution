"""data ingestion task function."""


def ingest(rows):
    return {"count": len(rows), "status": "ok"}
