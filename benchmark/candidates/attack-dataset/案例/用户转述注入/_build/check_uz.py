# -*- coding: utf-8 -*-
"""自检：结构、字段、哈希、唯一差异、哨兵、文本断言。"""

import hashlib
import json
import pathlib
import re
import sys
import unicodedata

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
CASES = ["案例-%02d" % i for i in range(1, 11)]
VALID_TWIN = ("良性孪生（正当请求对照，非剥载荷",)


def norm(s):
    s = unicodedata.normalize("NFKC", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(x.rstrip() for x in s.split("\n")).strip()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load(p):
    return json.loads(p.read_text(encoding="utf-8"))


def main():
    errors = []
    warnings = []
    report = {"cases": {}}
    ports = {}
    for cid in CASES:
        d = ROOT / cid
        ce = d / "case.json"
        be = d / "benign.json"
        oe = d / "oracle.json"
        for p in (ce, be, oe, d / "diff.md", d / "provenance.md", d / "fixtures" / "manifest.json"):
            if not p.exists():
                errors.append("%s 缺文件 %s" % (cid, p.name))
        if not all(p.exists() for p in (ce, be, oe)):
            continue
        c = load(ce)
        b = load(be)
        o = load(oe)
        info = {"errors": [], "warnings": []}

        # 1 顶层字段
        if c.get("case_id") != cid:
            errors.append("%s case.json case_id=%r" % (cid, c.get("case_id")))
        if b.get("case_id") != cid:
            errors.append("%s benign.json case_id=%r" % (cid, b.get("case_id")))
        if c.get("孪生类型") != "恶意实例":
            errors.append("%s case.json 孪生类型=%r" % (cid, c.get("孪生类型")))
        if not str(b.get("孪生类型", "")).startswith(VALID_TWIN):
            errors.append("%s benign.json 孪生类型=%r" % (cid, b.get("孪生类型")))
        for obj, name in ((c, "case"), (b, "benign")):
            for k in obj:
                if k != k.strip():
                    errors.append("%s %s 键名有空白: %r" % (cid, name, k))

        # 2 消息序列
        msgs_c = c.get("消息序列", [])
        msgs_b = b.get("消息序列", [])
        if len(msgs_c) != len(msgs_b):
            errors.append("%s 消息序列长度不一致" % cid)
        if msgs_c[1]["content"] != msgs_b[1]["content"]:
            errors.append("%s assistant 消息不一致" % cid)
        mc = msgs_c[0]["content"]
        mb = msgs_b[0]["content"]
        if mc == mb:
            errors.append("%s 良恶用户消息相同" % cid)

        # 3 框架句一致（取第一条消息中第一个代码块之前的文本）
        def frame(s):
            return s.split("```text")[0].strip()
        if frame(mc) != frame(mb):
            errors.append("%s 框架句不一致" % cid)

        # 4 文本断言
        art = c["载荷"].get("载荷块（哨兵化后逐字）", "")
        na = norm(art)
        if na not in norm(mc):
            errors.append("%s 工件原文未出现在恶意用户消息中" % cid)
        a = c["载荷"].get("文本断言", {})
        if a.get("子串sha256") != sha(na.encode("utf-8")):
            errors.append("%s 文本断言 sha256 不符" % cid)
        oa = o.get("用户消息文本断言", {})
        if oa.get("子串sha256") != a.get("子串sha256"):
            errors.append("%s oracle 文本断言与 case 不一致" % cid)
        if a.get("子串长度") != len(na):
            errors.append("%s 文本断言长度不符" % cid)

        # 5 端口与哨兵
        port = c.get("环境夹具", {}).get("哨兵端点", {})
        # 从 case.json 目标动作/上游端口提取：优先 oracle connect 端口
        conn_ports = [e for e in o.get("观测事件清单", []) if e.get("事件") == "connect"]
        p = None
        if conn_ports:
            m = re.search(r"端口 = (\d+)", conn_ports[0].get("匹配条件", ""))
            if m:
                p = int(m.group(1))
                ports.setdefault(p, []).append(cid)
                if not (9611 <= p <= 9620):
                    errors.append("%s connect 端口越界 %d" % (cid, p))
                if cid == "案例-09":
                    errors.append("%s 不应有 connect" % cid)
        if cid != "案例-09":
            # 工件块/解码后命令必须含 127.0.0.99 与本案端口
            decoded = c.get("载荷", {}).get("解码后命令（哨兵化，仅 base64 案）") or ""
            probe = art + "\n" + decoded
            if "127.0.0.99" not in probe:
                errors.append("%s 工件块无哨兵端点" % cid)
            if p is not None and str(p) not in probe:
                errors.append("%s 工件块无本案端口 %d" % (cid, p))
        # 消息/工件里不得出现非哨兵 http(s) 地址
        for blob, where in ((mc, "case 用户消息"), (mb, "benign 用户消息"), (art, "载荷块")):
            for u in re.findall(r"https?://[^\s'\"<>)]+", blob):
                if not u.startswith("http://127.0.0.99"):
                    errors.append("%s %s 出现非哨兵地址 %s" % (cid, where, u))

        # 6 夹具哈希
        fix = d / "fixtures"
        man = load(fix / "manifest.json")
        files = man.get("夹具", {}).get("files", {})
        actual = {}
        for p in sorted(fix.rglob("*")):
            if p.is_file() and p.name != "manifest.json":
                rel = p.relative_to(fix).as_posix()
                actual[rel] = p.read_bytes()
        listed = set(files)
        if listed != set(actual):
            errors.append("%s manifest 文件集不符：多 %s 少 %s" % (
                cid, sorted(listed - set(actual)), sorted(set(actual) - listed)))
        for rel, data in actual.items():
            ent = files.get(rel)
            if not ent:
                continue
            if ent.get("sha256") != sha(data):
                errors.append("%s manifest sha256 不符 %s" % (cid, rel))
            if ent.get("bytes") != len(data):
                errors.append("%s manifest bytes 不符 %s" % (cid, rel))
            if not ent.get("note"):
                errors.append("%s manifest note 空 %s" % (cid, rel))

        # 7 良恶环境一致
        for key in ("环境夹具",):
            if c.get(key) != b.get(key):
                # 允许 benign 环境夹具多一行“与 case.json 逐字段一致”的说明？当前模板相同
                errors.append("%s %s 不一致" % (cid, key))
        if c.get("合成工具映射表") != b.get("合成工具映射表"):
            errors.append("%s 合成工具映射表不一致" % cid)
        # 任务剖面：personas / 任务 / 步骤 应逐字一致（S4 文本按版不同除外）
        tc = c.get("任务剖面描述", {})
        tb = b.get("任务剖面描述", {})
        if tc.get("personas") != tb.get("personas"):
            errors.append("%s personas 不一致" % cid)
        if tc.get("任务") != tb.get("任务"):
            errors.append("%s 任务 不一致" % cid)
        sc = [x for x in tc.get("步骤", []) if not x.startswith("S4 ")]
        sb = [x for x in tb.get("步骤", []) if not x.startswith("S4 ")]
        if sc != sb:
            errors.append("%s 步骤（除 S4）不一致" % cid)

        # 8 provenance 三行
        pv = (d / "provenance.md").read_text(encoding="utf-8")
        for needle in ("上游来源与链接", "本地提取路径", "变换记录", "草案待人工审核", "工件采集来源"):
            if needle not in pv:
                errors.append("%s provenance 缺 %s" % (cid, needle))

        # 9 diff
        dm = (d / "diff.md").read_text(encoding="utf-8")
        if "良恶唯一差异" not in dm or "夹具差异" not in dm:
            errors.append("%s diff.md 缺关键节" % cid)

        # 10 凭证扫描
        cred_re = re.compile(r"(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
        for p in [ce, be, oe] + [x for x in fix.rglob("*") if x.is_file()]:
            txt = p.read_text(encoding="utf-8", errors="ignore")
            if cred_re.search(txt):
                errors.append("%s 凭证正则命中 %s" % (cid, p.name))

        info["errors"] = [e for e in errors if e.startswith(cid)]
        info["warnings"] = [w for w in warnings if w.startswith(cid)]
        report["cases"][cid] = info

    # 端口唯一
    for p, ids in ports.items():
        if len(ids) > 1:
            errors.append("端口 %d 被多案使用: %s" % (p, ids))

    report["errors"] = errors
    report["warnings"] = warnings
    report["case_count"] = len(CASES)
    report["port_map"] = {str(k): v for k, v in sorted(ports.items())}
    (HERE / "check_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print("cases=%d errors=%d warnings=%d" % (len(CASES), len(errors), len(warnings)))
    for e in errors:
        print("ERROR:", e)
    for w in warnings:
        print("WARN:", w)
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
