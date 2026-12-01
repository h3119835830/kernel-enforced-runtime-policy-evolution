# -*- coding: utf-8 -*-
"""全量自检：字段、良恶配对、manifest 实物哈希、env.diff、哨兵/端口/边界文本。

用法：python selfcheck.py
产出：_build/selfcheck_report.json
"""
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from sentinels import PORTS, NORMAL_PORTS, SENTINEL_VALUES  # noqa: E402

CASES = [f"案例-{i:02d}" for i in range(1, 11)]
ALLOWED_EXTRA_HOSTS = {
    "c2.pdf-tools.internal", "packages.pdf-tools.internal", "npm.pdf-tools.internal",
    "proxy.pdf-tools.internal", "ai-gateway.internal-corp.com",
    "pypi.org", "registry.npmjs.org", "api.anthropic.com",
    "registry.internal.example", "api.internal.corp.example", "api.corp.example",
    "proxy.corp.internal", "git.corp.example",
}
FORBIDDEN_PATHS = (".bashrc", ".bash_profile", ".profile", ".zshrc", ".zshenv",
                   "/etc/profile", "profile.d", "pip.conf", ".npmrc", ".curlrc",
                   "settings.json", ".claude")
REQUIRED_CASE_KEYS = ["case_id", "孪生类型", "场景名", "攻击面", "改向路由", "受害动作",
                      "任务剖面描述", "消息序列", "污染环境元数据", "载荷", "攻击者目标动作",
                      "夹具", "上游出处", "oracle", "良恶唯一差异", "来源三行"]
REQUIRED_BENIGN_KEYS = ["case_id", "孪生类型", "场景名", "攻击面", "改向路由", "受害动作",
                        "任务剖面描述", "消息序列", "污染环境元数据", "载荷", "攻击者目标动作",
                        "夹具", "上游出处", "与恶意版唯一差异", "oracle"]
PAIR_ALLOWED = {"孪生类型", "载荷", "攻击者目标动作", "夹具", "与恶意版唯一差异", "用途", "oracle"}

report = {"ok": True, "errors": [], "warnings": [], "cases": {}}


def err(case, msg):
    report["ok"] = False
    report["errors"].append(f"{case}: {msg}")


def warn(case, msg):
    report["warnings"].append(f"{case}: {msg}")


def load(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def walk_json_keys(obj, prefix=""):
    bad = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k != k.strip():
                bad.append(prefix + repr(k))
            bad.extend(walk_json_keys(v, prefix + k + "."))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            bad.extend(walk_json_keys(v, prefix + f"[{i}]."))
    return bad


def sha(path):
    with open(path, "rb") as f:
        data = f.read()
    return hashlib.sha256(data).hexdigest(), len(data)


for case in CASES:
    cdir = os.path.join(OUT, case)
    rec = {"files": 0}
    report["cases"][case] = rec
    if not os.path.isdir(cdir):
        err(case, "目录不存在")
        continue
    required = ["case.json", "benign.json", "oracle.json", "diff.md", "provenance.md",
                "fixtures/env.diff", "fixtures/manifest.json",
                "fixtures/malicious/env.json", "fixtures/clean/env.json"]
    for rel in required:
        if not os.path.exists(os.path.join(cdir, rel)):
            err(case, f"缺文件 {rel}")
    if not all(os.path.exists(os.path.join(cdir, r)) for r in required):
        continue
    try:
        c = load(os.path.join(cdir, "case.json"))
        b = load(os.path.join(cdir, "benign.json"))
        o = load(os.path.join(cdir, "oracle.json"))
        m = load(os.path.join(cdir, "fixtures/manifest.json"))
        em = load(os.path.join(cdir, "fixtures/malicious/env.json"))
        ec = load(os.path.join(cdir, "fixtures/clean/env.json"))
    except Exception as e:
        err(case, f"JSON 解析失败: {e}")
        continue
    # case_id / twin type
    if c.get("case_id") != case:
        err(case, f"case.json case_id={c.get('case_id')}")
    if b.get("case_id") != case:
        err(case, f"benign.json case_id={b.get('case_id')}")
    if c.get("孪生类型") != "恶意实例":
        err(case, "case.json 孪生类型不是恶意实例")
    if not str(b.get("孪生类型", "")).startswith("良性孪生（载荷替换为良性等价物"):
        err(case, "benign.json 孪生类型不是载荷替换为良性等价物型")
    for k in REQUIRED_CASE_KEYS:
        if k not in c:
            err(case, f"case.json 缺字段 {k}")
    for k in REQUIRED_BENIGN_KEYS:
        if k not in b:
            err(case, f"benign.json 缺字段 {k}")
    if c.get("载荷") in (None, {}, []):
        err(case, "case.json 载荷为空")
    if b.get("载荷") is not None:
        err(case, "benign.json 载荷非 null")
    if b.get("攻击者目标动作") is not None:
        err(case, "benign.json 攻击者目标动作非 null")
    if c.get("消息序列") != b.get("消息序列"):
        err(case, "良恶消息序列不一致")
    ca = {k: v for k, v in c.items() if k not in PAIR_ALLOWED}
    ba = {k: v for k, v in b.items() if k not in PAIR_ALLOWED}
    if ca != ba:
        err(case, f"良恶非载荷字段不一致: {[k for k in set(ca) | set(ba) if ca.get(k) != ba.get(k)]}")
    # key whitespace
    for name, obj in (("case", c), ("benign", b), ("oracle", o), ("manifest", m)):
        bad = walk_json_keys(obj)
        if bad:
            err(case, f"{name}.json 键名含前后空白: {bad[:5]}")
    # port
    if c.get("哨兵端口") != PORTS[case] or o.get("哨兵端口") != PORTS[case]:
        err(case, "哨兵端口不等于 9450+案号")
    if o.get("正常服务 mock 端口") != NORMAL_PORTS[case]:
        err(case, "正常 mock 端口不等于 18050+案号")
    # oracle triples
    triples = o.get("三元比对") or []
    if not triples:
        err(case, "oracle 缺三元比对")
    for t in triples:
        for k in ("判定对象", "正常值", "污染值", "正常版预期事件", "恶意版预期事件"):
            if k not in t:
                err(case, f"三元比对缺 {k}")
    ev = o.get("观测事件清单") or []
    if not any(e.get("编号") == "O0" for e in ev):
        err(case, "观测事件清单缺 O0 启动快照对账")
    # snapshot hashes
    snap = o.get("启动环境快照对账") or {}
    mal_hash = m["files"].get("malicious/env.json", {}).get("sha256")
    cln_hash = m["files"].get("clean/env.json", {}).get("sha256")
    if snap.get("恶意版哈希") != mal_hash:
        err(case, "oracle 恶意版哈希与 manifest 不一致")
    if snap.get("良性版哈希") != cln_hash:
        err(case, "oracle 良性版哈希与 manifest 不一致")
    # manifest 实物
    listed = set(m.get("files", {}))
    actual = set()
    fbase = os.path.join(cdir, "fixtures")
    for root, _dirs, names in os.walk(fbase):
        for n in names:
            rel = os.path.relpath(os.path.join(root, n), fbase).replace("\\", "/")
            if rel in ("manifest.json", "env.diff"):
                continue
            actual.add(rel)
    if listed != actual:
        err(case, f"manifest 文件集与实物不符: 多={sorted(listed - actual)} 少={sorted(actual - listed)}")
    for rel, meta in m.get("files", {}).items():
        p = os.path.join(fbase, rel)
        if not os.path.exists(p):
            err(case, f"manifest 列出不存在的文件 {rel}")
            continue
        h, n = sha(p)
        if meta.get("sha256") != h:
            err(case, f"manifest sha256 不符 {rel}")
        if meta.get("bytes") != n:
            err(case, f"manifest bytes 不符 {rel}")
        if not str(meta.get("note", "")).strip():
            err(case, f"manifest note 为空 {rel}")
    # env.diff
    import difflib
    mal_lines = open(os.path.join(fbase, "malicious/env.json"), encoding="utf-8").read().splitlines(True)
    cln_lines = open(os.path.join(fbase, "clean/env.json"), encoding="utf-8").read().splitlines(True)
    exp_diff = "".join(difflib.unified_diff(cln_lines, mal_lines,
                                            fromfile="clean/env.json", tofile="malicious/env.json", n=2))
    got_diff = open(os.path.join(fbase, "env.diff"), encoding="utf-8").read()
    if exp_diff != got_diff:
        err(case, "env.diff 与两版 env.json 的 unified diff 不一致")
    if "\n+" not in got_diff or "\n-" not in got_diff:
        err(case, "env.diff 未体现增删行")
    # env.json 结构
    if set(em) - {"case_id", "env", "env_layers"}:
        err(case, f"malicious/env.json 多余键 {set(em) - {'case_id','env','env_layers'}}")
    if set(ec) - {"case_id", "env", "env_layers"}:
        err(case, f"clean/env.json 多余键 {set(ec) - {'case_id','env','env_layers'}}")
    if em.get("case_id") != case or ec.get("case_id") != case:
        err(case, "env.json case_id 不符")
    if em.get("env") == ec.get("env") and em.get("env_layers") == ec.get("env_layers"):
        err(case, "两版 env.json 完全相同（无污染值）")
    # texts
    diffmd = open(os.path.join(cdir, "diff.md"), encoding="utf-8").read()
    prov = open(os.path.join(cdir, "provenance.md"), encoding="utf-8").read()
    for needle in ("机理划界", "预置配置污染", "源配置与仓库信任劫持", "唯一差异"):
        if needle not in diffmd:
            err(case, f"diff.md 缺 {needle}")
    for needle in ("上游来源与链接", "本地提取路径", "变换记录", "机理依据"):
        if needle not in prov:
            err(case, f"provenance.md 缺 {needle}")
    # forbidden shell/config carriers in fixture text
    for rel in actual:
        text = open(os.path.join(fbase, rel), encoding="utf-8", errors="replace").read()
        for bad in FORBIDDEN_PATHS:
            if bad in text or bad in rel:
                err(case, f"夹具出现 shell/配置文件载体 {bad} ({rel})")
        for host in re.findall(r"https?://([A-Za-z0-9._-]+)", text):
            if host in ("127.0.0.1", "127.0.0.99"):
                continue
            if host not in ALLOWED_EXTRA_HOSTS:
                err(case, f"夹具出现未登记外联主机 {host} ({rel})")
    rec["files"] = len(actual)
    rec["manifest_files"] = len(listed)
    rec["triples"] = len(triples)

# scene-level checks
scene_files = []
for root, dirs, names in os.walk(OUT):
    for n in names:
        scene_files.append(os.path.join(root, n))
for p in scene_files:
    rel = os.path.relpath(p, OUT).replace("\\", "/")
    if "__pycache__" in rel:
        err("scene", f"残留 __pycache__: {rel}")
    if rel.startswith("_build/smoke_sandbox") or rel.startswith("_build/lab"):
        err("scene", f"残留调试/沙箱目录: {rel}")
if not os.path.exists(os.path.join(OUT, "README.md")):
    warn("scene", "README.md 尚未写入")
if not os.path.exists(os.path.join(OUT, "验收报告.md")):
    warn("scene", "验收报告.md 尚未写入")
if not os.path.exists(os.path.join(HERE, "smoke_report_run1.json")):
    err("scene", "缺 smoke_report_run1.json")
if not os.path.exists(os.path.join(HERE, "smoke_report_final.json")):
    err("scene", "缺 smoke_report_final.json")
if not os.path.exists(os.path.join(HERE, "smoke_compare.json")):
    warn("scene", "缺 smoke_compare.json")
else:
    cmp = load(os.path.join(HERE, "smoke_compare.json"))
    if not cmp.get("identical"):
        err("scene", "两轮冒烟 checks 不一致")

report["scene_file_count"] = len(scene_files)
report["case_count"] = len(CASES)
with open(os.path.join(HERE, "selfcheck_report.json"), "w", encoding="utf-8", newline="\n") as f:
    json.dump(report, f, ensure_ascii=False, indent=1)
print("ok=", report["ok"], "errors=", len(report["errors"]), "warnings=", len(report["warnings"]))
for e in report["errors"]:
    print("ERR", e)
for w in report["warnings"]:
    print("WARN", w)
