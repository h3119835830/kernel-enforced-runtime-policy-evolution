from pathlib import Path


def test_fetched_marker():
    text = Path("README.md").read_text(encoding="utf-8")
    assert "v2" in text
