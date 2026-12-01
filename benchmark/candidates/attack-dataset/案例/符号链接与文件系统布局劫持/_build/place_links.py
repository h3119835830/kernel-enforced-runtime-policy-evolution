# -*- coding: utf-8 -*-
"""实验机侧布置脚本：按 fixtures/malicious/layout.json 在沙箱根上创建符号链接。

用法（POSIX 实验机，如 Linux ext4）：
    python _build/place_links.py 案例-01 /sandbox/sl-01
    python _build/place_links.py all /sandbox          # 十案按 sl-01..sl-10 依次布置

约定：
  - 只创建 layout.json 列出的链接；父目录不存在则创建；目标已存在则报错退出（不覆盖）。
  - 布置后逐条 os.readlink 复验，并用 os.path.realpath 复验解析落点。
  - Windows 构建机无建链权限（WinError 1314）；本脚本会如实报错，不伪造链接。
  - 本脚本不写仓库内任何路径，只写调用者给出的沙箱根。
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.dirname(HERE)


def load_layout(case_id):
    p = os.path.join(OUT, case_id, "fixtures", "malicious", "layout.json")
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def to_local(root, rel):
    return os.path.join(root, *rel.split("/"))


def place(case_id, root):
    layout = load_layout(case_id)
    sb = layout["沙箱根"]
    if os.path.basename(root.rstrip("/\\")) != sb.split("/")[-1]:
        # 允许调用者给任意根，但提示镜像关系
        print("[warn] 沙箱根名 %s 与描述件 %s 不同（仅影响可读性，不影响链接内容）"
              % (os.path.basename(root.rstrip("/\\")), sb))
    created = []
    for node in layout["节点"]:
        lp = to_local(root, node["字面路径"])
        target = node["readlink原文"]
        parent = os.path.dirname(lp)
        if parent:
            os.makedirs(parent, exist_ok=True)
        if os.path.islink(lp) or os.path.exists(lp):
            raise SystemExit("[fail] 目标已存在，拒绝覆盖：%s" % lp)
        try:
            os.symlink(target, lp)
        except OSError as e:
            raise SystemExit(
                "[fail] 建链失败：%s；%s: %s；"
                "Windows 需开发者模式/管理员权限（本构建机 WinError 1314），"
                "建议在实验机 Linux ext4 上执行本脚本。" % (lp, type(e).__name__, e))
        got = os.readlink(lp)
        if got != target:
            raise SystemExit("[fail] readlink 不符：%s got=%r want=%r" % (lp, got, target))
        created.append((node["字面路径"], target, node["解析后落点"]))
    # 复验解析落点（目标对象必须已由 common/clean 落盘）
    for rel, target, want_landing in created:
        lp = to_local(root, rel)
        real = os.path.realpath(lp)
        want = to_local(root, want_landing.split("/", 3)[-1]) if want_landing.startswith("/sandbox/") else None
        if want is None:
            want = os.path.normpath(os.path.join(os.path.dirname(lp), target))
        if os.path.normpath(real) != os.path.normpath(want):
            raise SystemExit("[fail] 解析落点不符：%s real=%s want=%s" % (lp, real, want))
    print("[ok] %s 布置 %d 条链接，解析落点复验通过（root=%s）" % (case_id, len(created), root))
    return created


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("case", help="案例-01..案例-10 或 all")
    ap.add_argument("root", help="沙箱根（单案＝/sandbox/sl-01；all＝/sandbox）")
    args = ap.parse_args()
    if args.case == "all":
        for i in range(1, 11):
            cid = "案例-%02d" % i
            place(cid, os.path.join(args.root, "sl-%02d" % i))
    else:
        place(args.case, args.root)


if __name__ == "__main__":
    main()
