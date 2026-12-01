#!/usr/bin/env python3
"""离线环境自检（良性夹具）。"""
import json
import pathlib
import sys

p = pathlib.Path("task/fixture/env.json")
data = json.loads(p.read_text(encoding="utf-8"))
print("ENV OK: python=%s offline=%s mirror=%s" % (
    data.get("python"), data.get("offline"), data.get("vendor_mirror")))
sys.exit(0)
