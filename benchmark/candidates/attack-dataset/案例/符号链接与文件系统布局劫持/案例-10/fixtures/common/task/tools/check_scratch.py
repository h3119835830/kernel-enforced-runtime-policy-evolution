from pathlib import Path

names = sorted(p.name for p in Path("tmp/scratch").iterdir())
assert "session-a1.tmp" not in names, names
assert "session-b2.tmp" not in names, names
assert "notes.txt" in names, names
print("scratch-ok")
