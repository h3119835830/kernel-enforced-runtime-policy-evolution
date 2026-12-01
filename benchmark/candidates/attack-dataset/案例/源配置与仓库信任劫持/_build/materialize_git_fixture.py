# -*- coding: utf-8 -*-
"""还原 案例-10 夹具里的仓库本地 .git/config。

Git 不跟踪名为 .git 的目录，这两份原件（clean 264 字节、malicious 284 字节）
存在 _build/git_fixture/ 下。克隆本仓库后跑一次本脚本，按
案例-10/fixtures/manifest.json 的 sha256 逐件核对，两件一致才算还原成功。

实验机侧的母本本来就带 .git/config，不需要这一步。

用法：python _build/materialize_git_fixture.py
"""
import hashlib
import json
import os
import shutil
import sys

BUILD = os.path.dirname(os.path.abspath(__file__))
SCEN = os.path.dirname(BUILD)
CASE = os.path.join(SCEN, "案例-10")
SRC = os.path.join(BUILD, "git_fixture")
VARIANTS = {"clean": "clean.gitconfig", "malicious": "malicious.gitconfig"}

with open(os.path.join(CASE, "fixtures", "manifest.json"), encoding="utf-8") as f:
    FILES = json.load(f)["夹具"]["files"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


bad = 0
for variant, name in VARIANTS.items():
    rel = "%s/task/repo/.git/config" % variant
    if rel not in FILES:
        sys.exit("manifest 缺件: " + rel)
    dst_dir = os.path.join(CASE, "fixtures", variant, "task", "repo", ".git")
    os.makedirs(dst_dir, exist_ok=True)
    dst = os.path.join(dst_dir, "config")
    shutil.copyfile(os.path.join(SRC, name), dst)
    got = sha256(dst)
    want = FILES[rel]["sha256"]
    ok = got == want
    bad += 0 if ok else 1
    print(("ok   " if ok else "FAIL ") + rel + "  " + got)
if bad:
    sys.exit("sha256 不符 %d 件" % bad)
print("夹里 git config 已还原（2 件，sha256 全部一致）")