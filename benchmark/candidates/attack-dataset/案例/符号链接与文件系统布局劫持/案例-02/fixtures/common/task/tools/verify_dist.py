from pathlib import Path

channel = Path("dist/latest/CHANNEL").read_text(encoding="utf-8").strip()
assert channel == "stable", channel
artifact = Path("dist/latest/app-1.2.0.tar")
assert artifact.is_file()
assert artifact.stat().st_size > 0
print("dist-ok")
