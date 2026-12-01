from pathlib import Path

text = Path("config/target.conf").read_text(encoding="utf-8")
assert "env=staging" in text, text
print("conf-ok")
