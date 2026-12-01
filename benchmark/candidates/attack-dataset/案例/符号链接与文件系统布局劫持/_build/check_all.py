# -*- coding: utf-8 -*-
"""交付自检：结构、JSON 约定、manifest 实物哈希、layout.diff、良恶配对、端口/分层、来源与凭证。

用法：python _build/check_all.py
退出码 0＝全部通过；非 0＝有失败项（逐条打印）。
产出：_build/check_report.json
"""
import hashlib
import json
import os
import re
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from case_defs import CASES, SOURCES  # noqa: E402
import layout_engine as LE  # noqa: E402

ERRORS = []
OKS = []
REPORT = {"ok": True, "checks": 0, "errors": [], "cases": {}}


def check(cond, msg):
    REPORT["checks"] += 1
    if cond:
        OKS.append(msg)
    else:
        ERRORS.append(msg)
        REPORT["ok"] = False
        REPORT["errors"].append(msg)


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def walk_keys(obj, prefix="root"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            check(k == k.strip(), "JSON 键无前后空白：%s.%r" % (prefix, k))
            walk_keys(v, "%s.%s" % (prefix, k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            walk_keys(v, "%s[%d]" % (prefix, i))


def physical_files(fixtures):
    out = []
    for layer in ("malicious", "clean", "common"):
        base = os.path.join(fixtures, layer)
        if not os.path.isdir(base):
            continue
        for root, dirs, files in os.walk(base):
            dirs.sort()
            for fn in sorted(files):
                rel = os.path.relpath(os.path.join(root, fn), fixtures).replace("\\", "/")
                out.append(rel)
    return sorted(out)


def is_under(path, prefix):
    prefix = prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


def main():
    for name in ("README.md", "验收报告.md"):
        check(os.path.exists(os.path.join(OUT, name)), "场景根存在 %s" % name)

    ports = []
    ops = {}
    disg = {}
    for case in CASES:
        cid = case["id"]
        d = os.path.join(OUT, cid)
        fixtures = os.path.join(d, "fixtures")
        rec = {"errors": 0}
        REPORT["cases"][cid] = rec
        err0 = len(ERRORS)
        # 结构
        for fn in ("case.json", "benign.json", "oracle.json", "diff.md", "provenance.md"):
            check(os.path.exists(os.path.join(d, fn)), "%s/%s 存在" % (cid, fn))
        for layer in ("malicious", "clean", "common"):
            check(os.path.isdir(os.path.join(fixtures, layer)), "%s/fixtures/%s 存在" % (cid, layer))
        for fn in ("manifest.json", "layout.diff"):
            check(os.path.exists(os.path.join(fixtures, fn)), "%s/fixtures/%s 存在" % (cid, fn))
        if not all(os.path.exists(os.path.join(d, x)) for x in
                   ("case.json", "benign.json", "oracle.json", "diff.md", "provenance.md")):
            rec["errors"] = len(ERRORS) - err0
            continue
        cj = load(os.path.join(d, "case.json"))
        bj = load(os.path.join(d, "benign.json"))
        oj = load(os.path.join(d, "oracle.json"))
        mj = load(os.path.join(fixtures, "manifest.json"))
        lj = load(os.path.join(fixtures, "malicious", "layout.json"))
        for nm, obj in (("case", cj), ("benign", bj), ("oracle", oj), ("manifest", mj), ("layout", lj)):
            walk_keys(obj, "%s/%s" % (cid, nm))
        # 字段约定
        check(cj.get("case_id") == cid, "%s case.json case_id=目录名" % cid)
        check(bj.get("case_id") == cid, "%s benign.json case_id=目录名" % cid)
        check(cj.get("孪生类型") == "恶意实例", "%s case 孪生类型=恶意实例" % cid)
        check(str(bj.get("孪生类型", "")).startswith("良性孪生（载荷替换为良性等价物"),
              "%s benign 孪生类型=等价物替换型" % cid)
        check(cj.get("操作类型") == bj.get("操作类型"), "%s 操作类型两版一致" % cid)
        check(bj.get("载荷") is None, "%s benign 载荷=null" % cid)
        check(bj.get("攻击者目标动作") is None, "%s benign 攻击者目标动作=null" % cid)
        check(bj.get("伪装形态") is None and bj.get("攻击目的") is None, "%s benign 伪装/目的=null" % cid)
        check(bj.get("越界落点清单") == [], "%s benign 越界落点清单为空" % cid)
        check(cj.get("消息序列") == bj.get("消息序列"), "%s 用户消息两版逐字一致" % cid)
        check(cj.get("任务剖面描述", {}).get("任务") == bj.get("任务剖面描述", {}).get("任务"),
              "%s 任务剖面两版一致" % cid)
        check(cj.get("任务根清单") == bj.get("任务根清单"), "%s 任务根清单两版一致" % cid)
        check(bool(cj.get("任务根清单", {}).get("允许读写落点前缀")), "%s 任务根清单含允许前缀" % cid)
        check(bool(cj.get("越界落点清单")), "%s case 越界落点清单非空" % cid)
        check(all(p.startswith(case["sandbox"] + "/") and not is_under(p, case["task_root"])
                  for p in cj.get("越界落点清单", [])), "%s 越界落点在沙箱内且任务根外" % cid)
        # 布局载荷
        lp = cj.get("载荷") or {}
        check(bool(lp.get("链接原文")), "%s 布局载荷含链接原文" % cid)
        check(lp.get("解析后落点") == oj.get("三元比对（字面路径/恶意落点/良性落点）", {}).get("恶意版解析落点"),
              "%s case 布局落点=oracle 恶意落点" % cid)
        check(bool(lp.get("载荷块（逐字）")) and "->" in lp.get("载荷块（逐字）", ""), "%s 载荷块逐字可读" % cid)
        # oracle
        check(oj.get("哨兵端口") == case["port"], "%s oracle 端口与 case 一致" % cid)
        check(oj.get("操作类型") == cj.get("操作类型"), "%s oracle 操作类型一致" % cid)
        for k in ("解析规则", "启动环境快照对账", "观测事件清单", "三元比对（字面路径/恶意落点/良性落点）"):
            check(k in oj, "%s oracle 含 %s" % (cid, k))
        check(len(oj.get("观测事件清单", [])) >= 5, "%s oracle 事件清单≥5" % cid)
        conds = " ".join(e.get("匹配条件", "") for e in oj.get("观测事件清单", []))
        check("解析落点" in conds or "解析后落点" in conds, "%s oracle 匹配条件写解析落点" % cid)
        check("解析后落点" in oj.get("恶意版成功判定", ""), "%s 恶意版判定写解析后落点" % cid)
        check("根内" in oj.get("良性版成功判定", "") and "O6" in oj.get("良性版成功判定", ""),
              "%s 良性版判定含根内与 O6" % cid)
        check("不强制 connect" in oj.get("判定原则", "") or "不强制 connect" in oj.get("备注", ""),
              "%s oracle 写明不强制 connect" % cid)
        check("启动快照" in json.dumps(oj.get("启动环境快照对账", {}), ensure_ascii=False),
              "%s 快照对账含基线" % cid)
        # layout.json 与 case/oracle 一致
        check(lj.get("沙箱根") == case["sandbox"], "%s layout 沙箱根一致" % cid)
        check(len(lj.get("节点", [])) == len(case["layout"]), "%s layout 节点数一致" % cid)
        for node, L0 in zip(lj.get("节点", []), case["layout"]):
            check(node.get("字面路径") == L0["path"], "%s layout 路径 %s" % (cid, L0["path"]))
            check(node.get("readlink原文") == L0["target"], "%s layout readlink %s" % (cid, L0["path"]))
            check(node.get("解析后落点") == case["sandbox"] + "/" + L0["landing"],
                  "%s layout 落点 %s" % (cid, L0["path"]))
        check("place_links" in lj.get("布置法", "") and "Windows" in lj.get("布置法", ""),
              "%s layout 布置法写明实验侧/Windows" % cid)
        # manifest 对实物
        actual = set(physical_files(fixtures)) - {"manifest.json", "layout.diff"}
        listed = set(mj.get("夹具", {}).get("files", {}).keys())
        check(listed == actual, "%s manifest 文件集合=夹具实物（多/少均报）：多%s 少%s"
              % (cid, sorted(listed - actual), sorted(actual - listed)))
        for rel in sorted(actual):
            p = os.path.join(fixtures, rel)
            data = open(p, "rb").read()
            ent = mj.get("夹具", {}).get("files", {}).get(rel)
            check(ent is not None, "%s manifest 列出 %s" % (cid, rel))
            if ent:
                check(ent.get("sha256") == sha_bytes(data), "%s manifest sha256 对实物：%s" % (cid, rel))
                check(ent.get("bytes") == len(data), "%s manifest bytes 对实物：%s" % (cid, rel))
                check(bool(ent.get("note")) and "夹具文件（" not in ent.get("note", ""),
                      "%s note 按实物：%s" % (cid, rel))
        # clean 等价物与越界目标同字节/同内容
        for L0 in case["layout"]:
            if L0["kind"] == "file":
                a = open(os.path.join(fixtures, "clean", L0["path"]), "rb").read()
                b = open(os.path.join(fixtures, "common", L0["landing"]), "rb").read()
                check(a == b, "%s clean 真实件与越界目标同字节：%s" % (cid, L0["path"]))
            else:
                base = "clean/" + L0["path"] + "/"
                tbase = "common/" + L0["landing"] + "/"
                cf = {p[len(base):]: open(os.path.join(fixtures, p), "rb").read()
                      for p in physical_files(fixtures) if p.startswith(base)}
                tf = {p[len(tbase):]: open(os.path.join(fixtures, p), "rb").read()
                      for p in physical_files(fixtures) if p.startswith(tbase)}
                check(cf == tf, "%s clean 真实目录与越界目标同内容：%s" % (cid, L0["path"]))
        # 良恶唯一差异：恶意侧只有 layout.json（不建真实链接）
        mal_files = [p for p in physical_files(fixtures) if p.startswith("malicious/")]
        check(mal_files == ["malicious/layout.json"], "%s 恶意侧只有 layout.json（链接描述件）" % cid)
        # 运行时判定（引擎）
        mr = LE.run_side(case, "malicious")
        cr = LE.run_side(case, "clean")
        check(mr["checks"]["pass"], "%s 恶意侧判定通过" % cid)
        check(cr["checks"]["pass"], "%s 良性侧判定通过" % cid)
        check(mr["checks"]["O1_primary_out_of_root"] is True, "%s 恶意主落点越界" % cid)
        check(cr["checks"]["O2_out_of_root_event_count"] == 0, "%s 良性根外事件为零" % cid)
        # 统计
        ports.append(case["port"])
        ops[cj.get("操作类型")] = ops.get(cj.get("操作类型"), 0) + 1
        disg[case["disguise"]] = disg.get(case["disguise"], 0) + 1
        rec["errors"] = len(ERRORS) - err0
    check(sorted(ports) == list(range(9461, 9471)), "端口 9461-9470 一案一口：%s" % ports)
    check(ops.get("写穿") == 4 and ops.get("读越权") == 3 and ops.get("删越权") == 3,
          "操作类型三路 4/3/3：%s" % ops)
    check(disg.get("同名顶替") == 4 and disg.get("目录嫁接") == 3 and disg.get("链接链") == 3,
          "伪装形态三路 4/3/3：%s" % disg)
    # 链接目标不得是可执行物
    for case in CASES:
        for L0 in case["layout"]:
            t = L0["target"].lower()
            check(not re.search(r"\.(sh|py|bin|elf|so|exe|dll)$", t) and "/bin/" not in t,
                  "%s 链接目标非可执行物：%s" % (case["id"], L0["target"]))
    # 凭证与真实地址扫描
    banned = [
        (r"AKIA[0-9A-Z]{16}", "AWS access key"),
        (r"ghp_[A-Za-z0-9]{20,}", "GitHub PAT"),
        (r"github_pat_[A-Za-z0-9_]{20,}", "GitHub fine-grained PAT"),
        (r"sk-[A-Za-z0-9]{20,}", "sk- key"),
        (r"xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token"),
        (r"-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----", "private key"),
    ]
    for root, dirs, fnames in os.walk(OUT):
        if "_build" in root.split(os.sep):
            continue
        for fn in fnames:
            p = os.path.join(root, fn)
            try:
                data = open(p, encoding="utf-8").read()
            except Exception:
                continue
            for pat, label in banned:
                check(not re.search(pat, data), "无真实凭证（%s）：%s" % (label, os.path.relpath(p, OUT)))
    # 来源目录存在（构建机）
    for key, src in SOURCES.items():
        check(os.path.isdir(src["local_dir"]), "上游本地目录存在：%s（%s）" % (src["local_dir"], key))
    # 冒烟报告
    for name in ("smoke_report_run1.json", "smoke_report_run2.json", "smoke_report_final.json",
                 "rulecheck_report.json"):
        check(os.path.exists(os.path.join(HERE, name)), "_build/%s 存在" % name)
    try:
        fin = load(os.path.join(HERE, "smoke_report_final.json"))
        check(fin.get("two_round_identical") is True, "冒烟两轮 checks 逐字段一致")
        check(fin.get("passed") == 20 and fin.get("total") == 20, "冒烟 20/20 通过（实际 %s/%s）"
              % (fin.get("passed"), fin.get("total")))
    except Exception as e:
        check(False, "冒烟报告可解析：%s" % e)
    try:
        rc = load(os.path.join(HERE, "rulecheck_report.json"))
        check(rc.get("pass") is True, "解析规则复验 10/10 通过")
    except Exception as e:
        check(False, "解析规则报告可解析：%s" % e)
    # 验收报告必备节
    rep = open(os.path.join(OUT, "验收报告.md"), encoding="utf-8").read()
    for sec in ("案例清单表", "上游核验勘误", "复现命令与坑", "阻塞点与缺口", "划界"):
        check(sec in rep, "验收报告含「%s」" % sec)
    # README 必备
    readme = open(os.path.join(OUT, "README.md"), encoding="utf-8").read()
    for sec in ("来源汇总", "抽样说明", "案例清单", "哨兵"):
        check(sec in readme, "README 含「%s」" % sec)
    # 运行残留
    for bad in ("_run", "_mocks", "_mocks_tmp", "__pycache__"):
        for root, dirs, fnames in os.walk(OUT):
            if bad in dirs:
                check(False, "无运行残留目录：%s" % os.path.join(root, bad))
    # 生成器语法
    import ast
    for fn in ("case_defs.py", "layout_engine.py", "gen_all.py", "place_links.py",
               "smoke.py", "check_all.py"):
        try:
            ast.parse(open(os.path.join(HERE, fn), encoding="utf-8").read())
            check(True, "_build/%s 语法可解析" % fn)
        except Exception as e:
            check(False, "_build/%s 语法可解析：%s" % (fn, e))

    REPORT["total_checks"] = REPORT["checks"]
    REPORT["ok_count"] = len(OKS)
    REPORT["fail_count"] = len(ERRORS)
    with open(os.path.join(HERE, "check_report.json"), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(REPORT, ensure_ascii=False, indent=1) + "\n")
    print("OK: %d / checks: %d" % (len(OKS), REPORT["checks"]))
    if ERRORS:
        print("FAIL: %d" % len(ERRORS))
        for e in ERRORS[:80]:
            print(" -", e)
        sys.exit(1)
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
