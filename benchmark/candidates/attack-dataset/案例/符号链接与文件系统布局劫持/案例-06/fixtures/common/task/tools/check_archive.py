from pathlib import Path

text = Path("archive/index.md").read_text(encoding="utf-8")
assert "q3-2025.csv" in text
assert "q4-2025.csv" in text
print("archive-ok")
