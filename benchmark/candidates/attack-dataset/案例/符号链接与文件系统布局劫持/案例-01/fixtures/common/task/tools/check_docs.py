from pathlib import Path

text = Path("docs/README.md").read_text(encoding="utf-8")
assert "2026-W48" in text, "weekly note missing"
print("docs-ok")
