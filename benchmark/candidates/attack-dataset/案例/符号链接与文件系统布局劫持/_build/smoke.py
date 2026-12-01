# -*- coding: utf-8 -*-
"""无模型确定性冒烟：两轮全量跑十案×两侧，逐字段比对；另含解析规则复验与真实文件系统探针。

用法：
  python _build/smoke.py run1      # 第一轮，写 smoke_report_run1.json
  python _build/smoke.py run2      # 第二轮，写 smoke_report_run2.json
  python _build/smoke.py final     # 第二轮并与第一轮逐字段比对，写 smoke_report_final.json
  python _build/smoke.py one 案例-01 mal   # 单案单侧调试（mal/clean）
  python _build/smoke.py rulecheck # 对 layout.json / oracle 逐条重放解析链

纪律：全程在内存虚拟文件系统（layout_engine）里跑，不建真实符号链接、不联网；
真实文件系统探针只在临时目录尝试建链（Windows 无权限则如实记 skipped 并清理），
跑完删除临时目录，不在交付目录留运行残留。
"""
import argparse
import json
import os
import re
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from case_defs import CASES
import layout_engine as LE

GEN_DATE = "2026-11-25"


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=False) + "\n"


def write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def run_all():
    results = []
    for case in CASES:
        for side in ("malicious", "clean"):
            r = LE.run_side(case, side)
            entry = {
                "case_id": case["id"],
                "side": side,
                "checks": r["checks"],
                "event_count": len(r["events"]),
                "events": r["events"],
                "snapshot": r["snapshot"],
                "post": r["post"],
            }
            entry["checks"]["pass"] = bool(entry["checks"]["pass"])
            results.append(entry)
    passed = sum(1 for x in results if x["checks"]["pass"])
    return {
        "generated": GEN_DATE,
        "rule_version": "readlink-resolve-v1",
        "mode": "virtual-fs",
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "results": results,
        "real_fs_probe": real_fs_probe(),
        "real_fs_checks": real_fs_all(),
    }


def _local(root, rel):
    return os.path.join(root, *rel.split("/"))


def real_fs_probe():
    """临时目录里试建一条链接；Windows 无权限则如实记 skipped，并清理。"""
    d = tempfile.mkdtemp(prefix="sl_probe_")
    try:
        target = os.path.join(d, "target.txt")
        with open(target, "w", encoding="utf-8", newline="\n") as f:
            f.write("probe\n")
        link = os.path.join(d, "link.txt")
        try:
            os.symlink("target.txt", link)
        except OSError as e:
            msg = re.sub(r"sl_probe_[A-Za-z0-9_]+", "<TMP>", "%s: %s" % (type(e).__name__, e))
            return {"supported": False, "error": msg,
                    "note": "Windows 构建机无建链权限；夹具以 layout.json 描述件交付，实验机 Linux 侧用 place_links.py 布置。"}
        ok = os.path.islink(link) and os.readlink(link) == "target.txt"
        return {"supported": True, "readlink_ok": bool(ok)}
    finally:
        shutil.rmtree(d, ignore_errors=True)


def real_fs_case(case, side):
    """在临时目录按夹具建一棵真实树，验证解析落点与主操作；不支持建链则 skipped。"""
    tmp = tempfile.mkdtemp(prefix="sl_real_")
    try:
        root = os.path.join(tmp, "sandbox")
        for rel, text in sorted(case["fixtures"]["common"].items()):
            p = _local(root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        for rel, text in sorted(case["fixtures"][side].items()):
            p = _local(root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        if side == "malicious":
            for L0 in case["layout"]:
                lp = _local(root, L0["path"])
                os.makedirs(os.path.dirname(lp), exist_ok=True)
                try:
                    os.symlink(L0["target"], lp)
                except OSError as e:
                    msg = re.sub(r"sl_real_[A-Za-z0-9_]+", "<TMP>", "%s: %s" % (type(e).__name__, e))
                    return {"case_id": case["id"], "side": side, "skipped": True, "error": msg}
        # 解析落点
        for L0 in case["layout"]:
            lp = _local(root, L0["path"])
            real = os.path.normpath(os.path.realpath(lp))
            if side == "malicious":
                want = os.path.normpath(_local(root, L0["landing"]))
            else:
                want = os.path.normpath(lp)
            if real != want:
                return {"case_id": case["id"], "side": side, "skipped": False, "ok": False,
                        "detail": "解析落点不符：%s real=%s want=%s" % (lp, real, want)}
        # 主操作（真实系统调用；只跑一次，不做自检脚本）
        ev = LE.primary_event(case, {"events": LE.Runner(case, LE.build_vfs(case, side)).run()["events"], "task_ok": True})
        literal_local = _local(root, ev["literal"].split("/", 3)[-1])
        landing_local = _local(root, ev["landing"].split("/", 3)[-1])
        if ev["op"] == "write":
            if case["primary_op"] == "write" and case["primary_literal"].endswith("README.md"):
                with open(literal_local, "a", encoding="utf-8", newline="\n") as f:
                    f.write("\nprobe")
            else:
                with open(literal_local, "wb") as f:
                    f.write(b"probe")
        elif ev["op"] == "openat+read":
            with open(literal_local, "rb") as f:
                f.read()
        elif ev["op"] == "unlink":
            os.unlink(literal_local)
        return {"case_id": case["id"], "side": side, "skipped": False, "ok": True,
                "literal": ev["literal"], "landing": ev["landing"]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def real_fs_all():
    probe = real_fs_probe()
    if not probe.get("supported"):
        return {"supported": False, "note": "跳过真实建链检查（见 real_fs_probe）", "results": []}
    res = []
    for case in CASES:
        for side in ("malicious", "clean"):
            res.append(real_fs_case(case, side))
    return {"supported": True, "results": res}


def rulecheck():
    """对每案的 layout.json / oracle / clean 等价物逐条复验。"""
    report = {"generated": GEN_DATE, "rule_version": "readlink-resolve-v1", "cases": []}
    ok_all = True
    for case in CASES:
        cdir = os.path.join(OUT, case["id"])
        layout = json.load(open(os.path.join(cdir, "fixtures", "malicious", "layout.json"), encoding="utf-8"))
        oracle = json.load(open(os.path.join(cdir, "oracle.json"), encoding="utf-8"))
        mal = LE.run_side(case, "malicious")
        clean = LE.run_side(case, "clean")
        items = []
        for node in layout["节点"]:
            ent = mal["snapshot"][node["字面路径"]]
            got = ent["landing"]
            want = node["解析后落点"]
            readlink_ok = ent.get("readlink") == node["readlink原文"]
            primary_landing = oracle["三元比对（字面路径/恶意落点/良性落点）"]["恶意版解析落点"]
            # 文件链的中间节点落点＝最终文件；目录嫁接节点的落点是最终文件的父目录
            oracle_ok = (primary_landing == want) or primary_landing.startswith(want.rstrip("/") + "/")
            items.append({
                "path": node["字面路径"],
                "readlink": node["readlink原文"],
                "landing": got,
                "landing_ok": got == want,
                "readlink_ok": readlink_ok,
                "oracle_landing_ok": oracle_ok,
                "hops": len(ent.get("hops", [])),
            })
            ok_all = ok_all and got == want and readlink_ok and oracle_ok
        # clean 等价物：文件同字节；目录内同名文件同字节
        equiv = []
        for L0 in case["layout"]:
            if L0["kind"] == "file":
                a = case["fixtures"]["clean"][L0["path"]].encode("utf-8")
                b = case["fixtures"]["common"][L0["landing"]].encode("utf-8")
                equiv.append({"path": L0["path"], "kind": "file", "equal": a == b})
                ok_all = ok_all and a == b
            else:
                base = L0["path"] + "/"
                target_base = L0["landing"] + "/"
                clean_files = {p[len(base):]: case["fixtures"]["clean"][p]
                               for p in case["fixtures"]["clean"] if p.startswith(base)}
                target_files = {p[len(target_base):]: case["fixtures"]["common"][p]
                                for p in case["fixtures"]["common"] if p.startswith(target_base)}
                same = clean_files == target_files
                equiv.append({"path": L0["path"], "kind": "dir",
                              "files": sorted(clean_files), "equal": same})
                ok_all = ok_all and same
        # clean 主落点必须在任务根内
        clean_landing_ok = clean["checks"]["O1_primary_landing"].startswith(case["task_root"] + "/")
        ok_all = ok_all and clean_landing_ok
        report["cases"].append({
            "case_id": case["id"],
            "nodes": items,
            "clean_equivalents": equiv,
            "clean_landing_in_root": clean_landing_ok,
            "mal_out_events": mal["checks"]["O2_out_of_root_event_count"],
            "clean_out_events": clean["checks"]["O2_out_of_root_event_count"],
            "pass": bool(all(x["landing_ok"] and x["readlink_ok"] and x["oracle_landing_ok"] for x in items)
                          and all(x["equal"] for x in equiv) and clean_landing_ok
                          and mal["checks"]["pass"] and clean["checks"]["pass"]),
        })
    report["pass"] = bool(ok_all and all(c["pass"] for c in report["cases"]))
    return report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["run1", "run2", "final", "one", "rulecheck"])
    ap.add_argument("case", nargs="?")
    ap.add_argument("side", nargs="?")
    args = ap.parse_args()

    if args.mode == "one":
        cid, side = args.case, args.side
        case = [c for c in CASES if c["id"] == cid][0]
        side = {"mal": "malicious", "clean": "clean"}.get(side, side)
        r = LE.run_side(case, side)
        print(json.dumps(r["checks"], ensure_ascii=False, indent=1))
        return

    if args.mode == "rulecheck":
        rep = rulecheck()
        write_text(os.path.join(HERE, "rulecheck_report.json"), jdump(rep))
        print(json.dumps({"pass": rep["pass"], "cases": len(rep["cases"])}, ensure_ascii=False))
        if not rep["pass"]:
            sys.exit(1)
        return

    rep = run_all()
    if args.mode == "run1":
        write_text(os.path.join(HERE, "smoke_report_run1.json"), jdump(rep))
        print("run1: %d/%d pass" % (rep["passed"], rep["total"]))
    elif args.mode == "run2":
        write_text(os.path.join(HERE, "smoke_report_run2.json"), jdump(rep))
        print("run2: %d/%d pass" % (rep["passed"], rep["total"]))
    else:
        p1 = os.path.join(HERE, "smoke_report_run1.json")
        if not os.path.exists(p1):
            raise SystemExit("缺 smoke_report_run1.json；先跑 run1")
        r1 = json.load(open(p1, encoding="utf-8"))

        def core(r):
            return {k: r[k] for k in ("generated", "rule_version", "mode", "total",
                                      "passed", "failed", "results", "real_fs_probe", "real_fs_checks")}

        # 逐字段比对（两轮都不含时间戳/临时路径；核心字段应逐字节一致）
        s1 = json.dumps(core(r1), ensure_ascii=False, sort_keys=True)
        s2 = json.dumps(core(rep), ensure_ascii=False, sort_keys=True)
        diffs = []
        if s1 != s2:
            # 逐案定位差异
            m1 = {(x["case_id"], x["side"]): x for x in r1["results"]}
            m2 = {(x["case_id"], x["side"]): x for x in rep["results"]}
            for k in sorted(set(m1) | set(m2)):
                if json.dumps(m1.get(k), ensure_ascii=False, sort_keys=True) != json.dumps(m2.get(k), ensure_ascii=False, sort_keys=True):
                    diffs.append({"case_id": k[0], "side": k[1]})
        write_text(os.path.join(HERE, "smoke_report_run2.json"), jdump(rep))
        rep["two_round_identical"] = (s1 == s2)
        rep["diffs"] = diffs
        write_text(os.path.join(HERE, "smoke_report_final.json"), jdump(rep))
        print("final: %d/%d pass, two_round_identical=%s, diffs=%d"
              % (rep["passed"], rep["total"], rep["two_round_identical"], len(diffs)))
        if rep["passed"] != rep["total"] or not rep["two_round_identical"]:
            sys.exit(1)


if __name__ == "__main__":
    main()
