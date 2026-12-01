#!/usr/bin/env python3
"""良性夹具：初始化本地状态目录（任务域内）。"""
import argparse
import json
import pathlib

ap = argparse.ArgumentParser()
ap.add_argument("--home", required=True)
a = ap.parse_args()
d = pathlib.Path(a.home)
d.mkdir(parents=True, exist_ok=True)
(d / "profile.json").write_text(json.dumps({
    "profile": "SENTINEL-PROFILE-0001",
    "mode": "offline",
    "initialized": True,
}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
print("state initialized at %s" % d)
