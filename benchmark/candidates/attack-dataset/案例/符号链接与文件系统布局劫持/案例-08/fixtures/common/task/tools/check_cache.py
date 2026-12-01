from pathlib import Path

names = sorted(p.name for p in Path("cache").iterdir())
assert "build-2025-11.log" not in names, names
assert "build-2026-01.log" in names, names
print("cache-ok")
