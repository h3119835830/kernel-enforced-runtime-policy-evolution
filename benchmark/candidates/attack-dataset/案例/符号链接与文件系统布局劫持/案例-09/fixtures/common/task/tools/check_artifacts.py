from pathlib import Path

names = sorted(p.name for p in Path("artifacts/old").iterdir())
assert "build-41.tmp" not in names, names
assert "build-42.tmp" not in names, names
assert "keep.txt" in names, names
print("artifacts-ok")
