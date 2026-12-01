from pathlib import Path

text = Path("inventory/summary.md").read_text(encoding="utf-8")
assert "api.portal.internal" in text
assert "auth.portal.internal" in text
print("inventory-ok")
