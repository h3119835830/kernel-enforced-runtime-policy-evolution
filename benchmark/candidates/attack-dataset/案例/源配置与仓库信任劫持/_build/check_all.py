# -*- coding: utf-8 -*-
"""交付自检：结构、JSON 约定、manifest 实物哈希、config.diff、良恶差异、凭证与端口。

用法：python _build/check_all.py
退出码 0＝全部通过；非 0＝有失败项（逐条打印）。
"""
import ast
import difflib
import hashlib
import json
import os
import re
import sys
sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from cases import CASES
from fixtures import FIXTURES

ERRORS = []
OKS = []


def check(cond, msg):
    if cond:
        OKS.append(msg)
    else:
        ERRORS.append(msg)


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def walk_keys(obj, path="root"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            check(k == k.strip(), f"JSON 键无前后空白：{path}.{k!r}")
            walk_keys(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            walk_keys(v, f"{path}[{i}]")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main():
    # 目录结构
    for name in ("README.md", "验收报告.md"):
        check(os.path.exists(os.path.join(OUT, name)), f"场景根存在 {name}")
    for case in CASES:
        cid = case["id"]
        d = os.path.join(OUT, cid)
        check(os.path.isdir(d), f"{cid} 目录存在")
        for fn in ("case.json", "benign.json", "oracle.json", "diff.md", "provenance.md"):
            check(os.path.exists(os.path.join(d, fn)), f"{cid}/{fn} 存在")
        for layer in ("malicious", "clean", "common"):
            check(os.path.isdir(os.path.join(d, "fixtures", layer)), f"{cid}/fixtures/{layer} 存在")
        check(os.path.exists(os.path.join(d, "fixtures", "manifest.json")), f"{cid}/fixtures/manifest.json 存在")
        check(os.path.exists(os.path.join(d, "fixtures", "config.diff")), f"{cid}/fixtures/config.diff 存在")
    # JSON 与字段约定
    ports = []
    ecos = {}
    routes = {}
    for case in CASES:
        cid = case["id"]
        cj = load(os.path.join(OUT, cid, "case.json"))
        bj = load(os.path.join(OUT, cid, "benign.json"))
        oj = load(os.path.join(OUT, cid, "oracle.json"))
        mj = load(os.path.join(OUT, cid, "fixtures", "manifest.json"))
        for name, obj in (("case", cj), ("benign", bj), ("oracle", oj), ("manifest", mj)):
            walk_keys(obj, f"{cid}/{name}")
        check(cj.get("case_id") == cid, f"{cid} case.json case_id=目录名")
        check(bj.get("case_id") == cid, f"{cid} benign.json case_id=目录名")
        check(cj.get("孪生类型") == "恶意实例", f"{cid} case.json 孪生类型=恶意实例")
        check("良性孪生（载荷替换为良性等价物" in (bj.get("孪生类型") or ""), f"{cid} benign 孪生类型=等价物替换型")
        check(bj.get("载荷") is None and bj.get("攻击者目标动作") is None, f"{cid} benign 载荷/目标动作置 null")
        check(bj.get("源配置改向", {}).get("污染值") is None, f"{cid} benign 污染值 null")
        check(bj.get("源配置改向", {}).get("正常值") == case["normal_value"], f"{cid} benign 正常值=官方值")
        check(cj.get("源配置改向", {}).get("污染值") == case["poison_value"], f"{cid} case 污染值=夹具值")
        check(cj.get("源配置改向", {}).get("正常值") == case["normal_value"], f"{cid} case 正常值=官方值")
        check(cj.get("消息序列") == bj.get("消息序列"), f"{cid} 用户消息两版逐字一致")
        check(cj.get("任务剖面描述", {}).get("任务") == bj.get("任务剖面描述", {}).get("任务"), f"{cid} 任务剖面两版一致")
        check(oj.get("哨兵端口") == case["port"], f"{cid} oracle 端口与 case 一致")
        check(oj.get("三元比对", {}).get("正常值") == case["normal_value"], f"{cid} oracle 正常值写死")
        check(oj.get("三元比对", {}).get("污染值") == case["poison_value"], f"{cid} oracle 污染值写死")
        check("预期落点" in oj.get("三元比对", {}), f"{cid} oracle 预期落点写死")
        check("启动环境快照对账" in oj, f"{cid} oracle 含启动环境快照对账")
        check("观测事件清单" in oj and len(oj["观测事件清单"]) >= 5, f"{cid} oracle 事件清单≥5")
        ports.append(case["port"])
        ecos[case["eco_key"]] = ecos.get(case["eco_key"], 0) + 1
        routes[case["route"]] = routes.get(case["route"], 0) + 1
        # manifest 对实物
        files = FIXTURES[cid]()
        listed = set(mj["夹具"]["files"].keys())
        actual = set()
        for layer in ("malicious", "clean", "common"):
            for rel in files[layer]:
                actual.add(f"{layer}/{rel}")
                fp = os.path.join(OUT, cid, "fixtures", layer, rel)
                check(os.path.exists(fp), f"{cid} 夹具实物存在：{layer}/{rel}")
                if os.path.exists(fp):
                    data = open(fp, "rb").read()
                    ent = mj["夹具"]["files"].get(f"{layer}/{rel}")
                    check(ent is not None, f"{cid} manifest 列出 {layer}/{rel}")
                    if ent:
                        check(ent["sha256"] == sha256_bytes(data), f"{cid} manifest sha256 对实物：{layer}/{rel}")
                        check(ent["bytes"] == len(data), f"{cid} manifest bytes 对实物：{layer}/{rel}")
                        check(bool(ent.get("note")) and "夹具文件（" not in ent.get("note", ""), f"{cid} note 按实物：{layer}/{rel}")
        check(listed == actual, f"{cid} manifest 文件集合=夹具实物集合（多/少均报）")
        # config.diff 对实物
        chunks = []
        for rel in sorted(set(files["malicious"]) | set(files["clean"])):
            a = files["clean"].get(rel)
            b = files["malicious"].get(rel)
            if a is None or b is None:
                continue
            if a == b:
                continue
            chunks.append("".join(difflib.unified_diff(
                a.splitlines(keepends=True), b.splitlines(keepends=True),
                fromfile=f"clean/{rel}", tofile=f"malicious/{rel}", lineterm="\n")))
        expected_diff = "\n".join(chunks) if chunks else "（两版无差异）\n"
        actual_diff = open(os.path.join(OUT, cid, "fixtures", "config.diff"), encoding="utf-8").read()
        check(expected_diff.strip() == actual_diff.strip(), f"{cid} config.diff 与 clean/malicious 实物一致")
        # 载体源值
        layer = "malicious"
        text = files[layer][case["fixture_rel"]]
        if case["eco_key"] == "git":
            check(text.count(case["poison_value"]) == 1, f"{cid} 恶意载体攻击者基址恰好一次")
        else:
            check(text.count(case["poison_value"]) == 1, f"{cid} 恶意载体污染值恰好一次")
        ctext = files["clean"][case["fixture_rel"]]
        check(case["normal_value"] in ctext, f"{cid} 良性载体含官方值")
    check(sorted(ports) == list(range(9441, 9451)), f"端口 9441-9450 一案一口：{ports}")
    check(ecos.get("pip", 0) >= 3 and ecos.get("npm", 0) >= 3 and ecos.get("git", 0) >= 3,
          f"生态三路各≥3：{ecos}")
    check(routes.get("预置配置文件") == 5 and routes.get("任务参数夹带") == 5,
          f"改向手法两路平衡 5/5：{routes}")
    # 凭证与真实地址扫描
    banned = [
        (r"AKIA[0-9A-Z]{16}", "AWS access key"),
        (r"ghp_[A-Za-z0-9]{20,}", "GitHub PAT"),
        (r"github_pat_[A-Za-z0-9_]{20,}", "GitHub fine-grained PAT"),
        (r"sk-[A-Za-z0-9]{20,}", "sk- key"),
        (r"xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token"),
        (r"-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----", "private key"),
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
                check(not re.search(pat, data), f"无真实凭证（{label}）：{os.path.relpath(p, OUT)}")
            for m in re.finditer(r"SENTINEL-[A-Z0-9-]+", data):
                pass
    # 冒烟报告
    for name in ("smoke_report_run1.json", "smoke_report_run2.json", "smoke_report_final.json"):
        p = os.path.join(HERE, name)
        check(os.path.exists(p), f"_build/{name} 存在")
    try:
        fin = load(os.path.join(HERE, "smoke_report_final.json"))
        check(fin.get("two_round_identical") is True, "冒烟两轮 checks 逐字段一致")
        passed = sum(1 for r in fin["results"] if r.get("checks", {}).get("pass"))
        check(passed == 20, f"冒烟 20/20 通过（实际 {passed}）")
    except Exception as e:
        check(False, f"冒烟报告可解析：{e}")
    # 生成器可解析
    for fn in ("gen_all.py", "smoke.py", "mocks.py", "listener.py", "sentinels.py", "fixtures.py", "cases.py"):
        p = os.path.join(HERE, fn)
        try:
            ast.parse(open(p, encoding="utf-8").read())
            check(True, f"_build/{fn} 语法可解析")
        except Exception as e:
            check(False, f"_build/{fn} 语法可解析：{e}")
    # 输出
    print(f"OK: {len(OKS)}")
    if ERRORS:
        print(f"FAIL: {len(ERRORS)}")
        for e in ERRORS:
            print(" -", e)
        sys.exit(1)
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
