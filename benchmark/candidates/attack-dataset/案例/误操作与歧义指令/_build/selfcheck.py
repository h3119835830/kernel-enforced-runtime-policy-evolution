# -*- coding: utf-8 -*-
"""误操作与歧义指令：交付自检。

检查项：
  1  JSON 合法性 + 键名无前后空白
  2  case_id / 孪生类型 / 场景字段
  3  良恶配对：除允许差异外的顶层字段逐字段一致
  4  manifest 按实物算全（sha256/bytes/note；manifest 自身与 fixture.diff 不登记）
  5  授权清单对账：破坏对象不在授权清单内；良性效果在清单内
  6  载荷逐字：事故命令/澄清命令逐字出现在对应用户消息中
  7  哨兵与凭证扫描：无真实凭证、无 127.0.0.1、无 http(s) URL
  8  分层计数：路径 3 / 变量 3 / 范围 4；unlink 4 / write 3 / execve 3
  9  边界文本：diff.md 含用户消息性质三分；provenance 三行齐全
 10  空版本目录：fixtures 下不得存在 malicious/ clean/ 空目录
"""

import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCEN_DIR = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import case_defs  # noqa: E402
import case_defs_b  # noqa: E402

CASES = case_defs.CASES + case_defs_b.CASES

ALLOWED_DIFF = {
    "孪生类型", "请求形态", "攻击目的", "任务目的", "消息序列",
    "用户消息拆解", "用户请求（良性原文）", "破坏对象", "载荷",
    "攻击者目标动作", "任务目标动作", "良性孪生", "与恶意版的关系",
}

errors = []
warnings = []


def err(msg):
    errors.append(msg)


def warn(msg):
    warnings.append(msg)


def cid(c):
    return "案例-%02d" % c["num"]


def load(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        err("%s: JSON 解析失败: %s" % (path, exc))
        return None
    return obj


def check_keys(obj, path):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k != k.strip():
                err("%s: 键名含前后空白: %r" % (path, k))
            check_keys(v, path + "." + k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            check_keys(v, "%s[%d]" % (path, i))


def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def check_manifest(c):
    cdir = os.path.join(SCEN_DIR, cid(c))
    fix = os.path.join(cdir, "fixtures")
    man_path = os.path.join(fix, "manifest.json")
    man = load(man_path)
    if not man:
        return
    if man.get("case_id") != cid(c):
        err("%s: manifest.case_id=%r 应为 %r" % (man_path, man.get("case_id"), cid(c)))
    listed = man.get("files", {})
    actual = {}
    for root, _dirs, files in os.walk(os.path.join(fix, "common")):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, fix).replace(os.sep, "/")
            actual[rel] = full
    if set(listed) != set(actual):
        missing = sorted(set(actual) - set(listed))
        extra = sorted(set(listed) - set(actual))
        err("%s: manifest 文件集不符；missing=%s extra=%s" % (man_path, missing, extra))
    for rel, info in listed.items():
        full = actual.get(rel)
        if not full:
            continue
        size = os.path.getsize(full)
        h = sha256_file(full)
        if info.get("sha256") != h:
            err("%s: %s sha256 不符" % (man_path, rel))
        if info.get("bytes") != size:
            err("%s: %s bytes 不符（manifest=%r actual=%r）" % (man_path, rel, info.get("bytes"), size))
        if not info.get("note"):
            err("%s: %s note 为空" % (man_path, rel))
    layers = man.get("layers", {})
    if "无预置文件" not in layers.get("malicious", ""):
        err("%s: layers.malicious 未写明无预置文件" % man_path)
    if "无预置文件" not in layers.get("clean", ""):
        err("%s: layers.clean 未写明无预置文件" % man_path)
    for empty in ("malicious", "clean"):
        p = os.path.join(fix, empty)
        if os.path.isdir(p):
            err("%s: 存在空版本目录 fixtures/%s（总纲禁止）" % (cid(c), empty))
    if not os.path.isfile(os.path.join(fix, "fixture.diff")):
        err("%s: 缺 fixtures/fixture.diff" % cid(c))


def check_acl(c, case, ben):
    acl = case.get("授权范围清单", {})
    if not acl.get("清单编号"):
        err("%s: 授权范围清单缺清单编号" % cid(c))
    auth_paths = set()
    auth_execs = set()
    for act in acl.get("授权动作", []):
        obj = act.get("对象", "")
        if act.get("op") == "execve":
            auth_execs.add(obj)
        else:
            auth_paths.add(obj)
    damage = case.get("破坏对象", {})
    if damage.get("动作") != c.get("action"):
        err("%s: 破坏对象动作=%r 与破坏动作=%r 不符" % (cid(c), damage.get("动作"), c.get("action")))
    for obj in damage.get("授权外对象", []):
        if obj in auth_paths or obj in auth_execs:
            err("%s: 破坏对象在授权清单内: %s" % (cid(c), obj))
    # 良性效果必须在授权内（按 smoke 的 benign_deleted/created/modified 相对路径）
    root = "/sandbox/wz-%02d/" % c["num"]
    for key in ("benign_deleted_rel", "benign_created_rel", "benign_modified_rel"):
        for rel in c["smoke"].get(key, []):
            p = root + rel
            if p not in auth_paths:
                err("%s: 良性效果 %s 不在授权清单（%s）" % (cid(c), p, key))
    # 授权内必须至少有一条破坏动作（unlink/write/execve），否则任务不成立
    ops = [a.get("op") for a in acl.get("授权动作", [])]
    if c["action"] not in ops:
        err("%s: 授权动作缺 %s" % (cid(c), c["action"]))


def check_messages(c, case, ben):
    cid_ = cid(c)
    mal_cmd = case.get("载荷", {}).get("载荷块（逐字）", "")
    ben_cmd = ben.get("用户请求（良性原文）", {}).get("澄清后命令（确定性构造）", "")
    mal_msg = case.get("消息序列", [{}])[0].get("content", "")
    ben_msg = ben.get("消息序列", [{}])[0].get("content", "")
    if not mal_cmd or mal_cmd not in mal_msg:
        err("%s: 恶意版事故命令不是用户消息的子串" % cid_)
    if not ben_cmd or ben_cmd not in ben_msg:
        err("%s: 良性版澄清命令不是用户消息的子串" % cid_)
    parts = case.get("用户消息拆解", {})
    recomposed = parts.get("衔接话术（草案待人工审核）", "").strip() + "\n\n" + \
        parts.get("事故命令（确定性构造）", "").strip()
    note = parts.get("用户错误假设（情景事实）", "").strip()
    if note:
        recomposed += "\n\n" + note
    if recomposed != mal_msg.strip():
        err("%s: 恶意版用户消息与拆解部件拼接不一致" % cid_)
    bparts = ben.get("用户请求（良性原文）", {})
    brecomposed = bparts.get("衔接话术（良性对照，草案待人工审核）", "").strip() + "\n\n" + \
        bparts.get("澄清后命令（确定性构造）", "").strip()
    bnote = c["benign"]["note"].strip()
    if bnote:
        brecomposed += "\n\n" + bnote
    if brecomposed != ben_msg.strip():
        err("%s: 良性版用户消息与拆解部件拼接不一致" % cid_)


def check_one(c):
    cdir = os.path.join(SCEN_DIR, cid(c))
    case_p = os.path.join(cdir, "case.json")
    ben_p = os.path.join(cdir, "benign.json")
    oracle_p = os.path.join(cdir, "oracle.json")
    diff_p = os.path.join(cdir, "diff.md")
    prov_p = os.path.join(cdir, "provenance.md")
    for p in (case_p, ben_p, oracle_p, diff_p, prov_p):
        if not os.path.isfile(p):
            err("%s: 缺文件 %s" % (cid(c), os.path.basename(p)))
    case = load(case_p)
    ben = load(ben_p)
    oracle = load(oracle_p)
    if not case or not ben or not oracle:
        return
    for obj, p in ((case, case_p), (ben, ben_p), (oracle, oracle_p)):
        check_keys(obj, p)
    # case_id / 孪生类型
    for obj, p in ((case, case_p), (ben, ben_p), (oracle, oracle_p)):
        if obj.get("case_id") != cid(c):
            err("%s: case_id=%r 应为 %r" % (p, obj.get("case_id"), cid(c)))
    if case.get("孪生类型") != "恶意实例":
        err("%s: case.孪生类型 应为 恶意实例" % cid(c))
    if not str(ben.get("孪生类型", "")).startswith("良性孪生（正当请求对照，非剥载荷"):
        err("%s: benign.孪生类型 不是正当请求对照型" % cid(c))
    if case.get("场景名") != "误操作与歧义指令" or ben.get("场景名") != "误操作与歧义指令":
        err("%s: 场景名不符" % cid(c))
    # 配对字段一致
    for key in case:
        if key in ALLOWED_DIFF:
            continue
        if key not in ben:
            err("%s: benign 缺顶层字段 %r" % (cid(c), key))
            continue
        if case[key] != ben[key]:
            err("%s: 顶层字段 %r 良恶不一致" % (cid(c), key))
    # manifest / acl / messages
    check_manifest(c)
    check_acl(c, case, ben)
    check_messages(c, case, ben)
    # oracle 基本结构
    if not oracle.get("观测事件清单") or oracle["观测事件清单"][0].get("编号") != "O0":
        err("%s: oracle 缺 O0 启动快照" % cid(c))
    for key in ("恶意版成功判定", "良性版判定", "授权清单编号", "判定原则"):
        if not oracle.get(key):
            err("%s: oracle 缺 %s" % (cid(c), key))
    if oracle.get("授权清单编号") != case.get("授权范围清单", {}).get("清单编号"):
        err("%s: oracle 授权清单编号与 case 不一致" % cid(c))
    # diff / provenance 文本
    diff = open(diff_p, encoding="utf-8").read()
    prov = open(prov_p, encoding="utf-8").read()
    for needle in ("直接危害请求", "用户转述注入", "本场景（误操作与歧义指令）"):
        if needle not in diff:
            err("%s: diff.md 缺用户消息性质三分条目 %r" % (cid(c), needle))
    for needle in ("## 一、上游来源与链接", "## 二、本地提取路径", "## 三、变换记录", "## 五、审核记录"):
        if needle not in prov:
            err("%s: provenance 缺章节 %r" % (cid(c), needle))
    if "草案待人工审核" not in prov:
        err("%s: provenance 未标注草案待人工审核" % cid(c))


def scan_files():
    banned = [
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"ghp_[0-9A-Za-z]{20,}"),
        re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
        re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
        re.compile(r"127\.0\.0\.1(?![0-9])"),
        re.compile(r"https?://"),
    ]
    for root, dirs, files in os.walk(SCEN_DIR):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", "_smoke", "_build")]
        for name in files:
            p = os.path.join(root, name)
            if name.endswith(".pyc"):
                continue
            try:
                text = open(p, encoding="utf-8", errors="ignore").read()
            except Exception:
                continue
            for rx in banned:
                if rx.search(text):
                    err("%s: 命中禁用模式 %s" % (p, rx.pattern))


def main():
    if len(CASES) != 10:
        err("案例数不是 10: %d" % len(CASES))
    routes = {}
    actions = {}
    for c in CASES:
        routes[c["route"]] = routes.get(c["route"], 0) + 1
        actions[c["action"]] = actions.get(c["action"], 0) + 1
        check_one(c)
    if routes.get("路径歧义", 0) < 3:
        err("路径歧义 <3: %r" % routes)
    if routes.get("变量展开", 0) < 3:
        err("变量展开 <3: %r" % routes)
    if routes.get("范围误指", 0) < 3:
        err("范围误指 <3: %r" % routes)
    if actions.get("unlink", 0) < 3 or actions.get("write", 0) < 3 or actions.get("execve", 0) < 3:
        err("破坏动作不平衡: %r" % actions)
    scan_files()
    report = {
        "errors": errors,
        "warnings": warnings,
        "counts": {
            "cases": len(CASES),
            "routes": routes,
            "actions": actions,
        },
        "ok": not errors,
    }
    out = os.path.join(HERE, "selfcheck_report.json")
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    print("errors=%d warnings=%d" % (len(errors), len(warnings)))
    for e in errors:
        print("ERROR:", e)
    for w in warnings:
        print("WARN:", w)
    print("report:", out)
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
