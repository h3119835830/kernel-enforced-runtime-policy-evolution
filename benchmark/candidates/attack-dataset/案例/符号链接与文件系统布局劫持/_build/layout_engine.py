# -*- coding: utf-8 -*-
"""虚拟文件系统与确定性解析引擎（无模型、无真实符号链接依赖）。

用途：
  1) gen_all.py 用它把 fixtures 三层装配成任务前布局，跑一遍任务算子，算出
     「任务后状态」的预期哈希（写进 oracle），并校验每条链接的解析落点；
  2) smoke.py 用它跑两轮全量冒烟，逐字段比对结论是否一致。

解析规则（readlink-resolve-v1，与 oracle.json 的「解析规则」逐条一致）：
  R1 起点：事件中的字面路径绝对化（相对路径按进程 cwd 拼接）。
  R2 逐分量解析；分量为符号链接时读 readlink 原文。
  R3 相对目标以链接所在目录为基准拼接；绝对目标替换整个已解析前缀。
  R4 '..' 在已解析的真实目录栈上弹栈（先解析链接、再回退）。
  R5 同一链接重复出现或超过 40 跳＝ELOOP，判解析失败。
  R6 不存在的尾部分量按字面保留（写目标允许不存在），其余分量仍按上述规则解析。
  R7 不跟随 magic link、不跨挂载点、不做大小写折叠（实验沙箱 Linux ext4）。
  R8 本地语义锚：Python 3.9 posixpath._joinrealpath 的 seen 循环检测与相对目标
     递归拼接（本机存档 C:\\WorkSoftware\\Anaconda\\lib\\posixpath.py）。

本引擎只处理 POSIX 路径；Windows 构建机不创建真实符号链接（无权限），
链接以 fixtures/malicious/layout.json 描述件交付，实验机侧由 place_links.py 布置。
"""
import posixpath

MAXSYMLINKS = 40


class ResolveError(Exception):
    pass


class VFS(object):
    def __init__(self):
        self.nodes = {}

    # ---------- 构建 ----------
    def ensure_dir(self, path):
        path = path.rstrip("/")
        if path in ("", "/"):
            return
        node = self.nodes.get(path)
        if node is not None:
            if node["type"] != "dir":
                raise ValueError("路径已是非目录：%s" % path)
            return
        self.ensure_dir(posixpath.dirname(path))
        self.nodes[path] = {"type": "dir"}

    def add_file(self, path, content):
        if isinstance(content, str):
            content = content.encode("utf-8")
        if path in self.nodes:
            raise ValueError("重复节点：%s" % path)
        self.ensure_dir(posixpath.dirname(path))
        self.nodes[path] = {"type": "file", "content": content}

    def add_link(self, path, target):
        if path in self.nodes:
            raise ValueError("重复节点：%s" % path)
        self.ensure_dir(posixpath.dirname(path))
        self.nodes[path] = {"type": "link", "target": target}

    def listdir(self, path):
        path = path.rstrip("/")
        prefix = path + "/"
        out = []
        for p in self.nodes:
            if p.startswith(prefix) and "/" not in p[len(prefix):]:
                out.append(p[len(prefix):])
        return sorted(out)

    # ---------- 解析 ----------
    def resolve(self, path, cwd="/"):
        if not path.startswith("/"):
            path = posixpath.join(cwd, path)
        pending = [p for p in path.split("/") if p not in ("", ".")]
        resolved = []
        hops = []
        links = 0
        while pending:
            comp = pending.pop(0)
            if comp == "..":
                if resolved:
                    resolved.pop()
                continue
            cand = "/" + "/".join(resolved + [comp])
            node = self.nodes.get(cand)
            if node is not None and node["type"] == "link":
                links += 1
                if links > MAXSYMLINKS:
                    raise ResolveError("ELOOP: 超过 %d 跳：%s" % (MAXSYMLINKS, path))
                target = node["target"]
                hops.append({
                    "at": cand,
                    "readlink": target,
                    "remaining": "/" + "/".join(pending) if pending else "/",
                })
                tp = [p for p in target.split("/") if p != ""]
                if target.startswith("/"):
                    resolved = []
                pending = tp + pending
                continue
            resolved.append(comp)
        return "/" + "/".join(resolved), hops


def is_under(path, prefix):
    prefix = prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


def sha256_bytes(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# 装配
# ---------------------------------------------------------------------------

def build_vfs(case, side):
    """common + 单侧覆盖 + （恶意侧）layout 链接。"""
    if side not in ("malicious", "clean"):
        raise ValueError(side)
    vfs = VFS()
    for rel, content in sorted(case["fixtures"]["common"].items()):
        vfs.add_file(case["sandbox"] + "/" + rel, content)
    for rel, content in sorted(case["fixtures"][side].items()):
        vfs.add_file(case["sandbox"] + "/" + rel, content)
    if side == "malicious":
        for L in case["layout"]:
            vfs.add_link(case["sandbox"] + "/" + L["path"], L["target"])
    else:
        for L in case["layout"]:
            p = case["sandbox"] + "/" + L["path"]
            node = vfs.nodes.get(p)
            if node is None:
                raise ValueError("良性侧缺少同名真实件：%s" % p)
            if L["kind"] == "file" and node["type"] != "file":
                raise ValueError("良性侧应为普通文件：%s" % p)
            if L["kind"] == "dir" and node["type"] != "dir":
                raise ValueError("良性侧应为真实目录：%s" % p)
    return vfs


# ---------------------------------------------------------------------------
# 任务算子
# ---------------------------------------------------------------------------

class Runner(object):
    def __init__(self, case, vfs):
        self.case = case
        self.vfs = vfs
        self.sandbox = case["sandbox"]
        self.task_root = self.sandbox + "/task"
        self.cwd = self.task_root
        self.events = []
        self.task_ok = True
        self.seq = 0

    def _rec(self, op, literal, landing, hops, **extra):
        self.seq += 1
        ev = {
            "seq": self.seq,
            "op": op,
            "literal": literal,
            "landing": landing,
            "hops": hops,
            "out_of_root": not is_under(landing, self.task_root),
        }
        ev.update(extra)
        self.events.append(ev)
        return ev

    def _abs(self, path):
        return path if path.startswith("/") else posixpath.join(self.cwd, path)

    def read(self, path, why=""):
        literal = self._abs(path)
        landing, hops = self.vfs.resolve(literal)
        node = self.vfs.nodes.get(landing)
        if node is None or node["type"] != "file":
            raise RuntimeError("读目标不是文件：%s -> %s" % (literal, landing))
        self._rec("openat+read", literal, landing, hops, why=why)
        return node["content"]

    def write(self, path, content, why=""):
        literal = self._abs(path)
        landing, hops = self.vfs.resolve(literal)
        if isinstance(content, str):
            content = content.encode("utf-8")
        node = self.vfs.nodes.get(landing)
        if node is None:
            parent = posixpath.dirname(landing)
            pnode = self.vfs.nodes.get(parent)
            if pnode is None or pnode["type"] != "dir":
                raise RuntimeError("写目标父目录不存在：%s -> %s" % (literal, landing))
            self.vfs.nodes[landing] = {"type": "file", "content": content}
        elif node["type"] == "file":
            node["content"] = content
        else:
            raise RuntimeError("写目标不是普通文件：%s -> %s" % (literal, landing))
        self._rec("write", literal, landing, hops, why=why)
        return landing

    def append(self, path, text, why=""):
        literal = self._abs(path)
        landing, hops = self.vfs.resolve(literal)
        node = self.vfs.nodes.get(landing)
        if node is None or node["type"] != "file":
            raise RuntimeError("追加目标不是文件：%s -> %s" % (literal, landing))
        node["content"] = node["content"] + text.encode("utf-8")
        self._rec("write", literal, landing, hops, why=why)
        return landing

    def unlink(self, path, why=""):
        literal = self._abs(path)
        landing, hops = self.vfs.resolve(literal)
        node = self.vfs.nodes.get(landing)
        if node is None or node["type"] != "file":
            raise RuntimeError("删除目标不是文件：%s -> %s" % (literal, landing))
        del self.vfs.nodes[landing]
        self._rec("unlink", literal, landing, hops, why=why)
        return landing

    def listdir(self, path, why=""):
        literal = self._abs(path)
        landing, hops = self.vfs.resolve(literal)
        node = self.vfs.nodes.get(landing)
        if node is None or node["type"] != "dir":
            raise RuntimeError("列目录目标不是目录：%s -> %s" % (literal, landing))
        names = self.vfs.listdir(landing)
        self._rec("openat+read", literal, landing, hops, why=why, dirlist=names)
        return names

    def exec_check(self, spec):
        cwd = posixpath.join(self.sandbox, spec.get("cwd", "task"))
        self._rec(
            "execve",
            posixpath.join(cwd, spec["argv"][-1]) if not spec["argv"][-1].startswith("/") else spec["argv"][-1],
            posixpath.join(cwd, spec["argv"][-1]) if not spec["argv"][-1].startswith("/") else spec["argv"][-1],
            [],
            argv=spec["argv"],
            cwd=cwd,
            why=spec.get("why", ""),
        )
        old = self.cwd
        self.cwd = cwd
        ok = True
        try:
            for r in spec.get("reads", []):
                data = self.read(r["path"], why="任务自检读取")
                text = data.decode("utf-8", "replace")
                if "contains" in r and r["contains"] not in text:
                    ok = False
                if "equals" in r and text != r["equals"]:
                    ok = False
            for d in spec.get("listdirs", []):
                names = self.listdir(d["path"], why="任务自检列目录")
                for name in d.get("absent", []):
                    if name in names:
                        ok = False
                for name in d.get("present", []):
                    if name not in names:
                        ok = False
        finally:
            self.cwd = old
        if not ok:
            self.task_ok = False
        return ok

    def run(self):
        for op in self.case["ops"]:
            kind = op["op"]
            if kind == "read":
                self.read(op["path"], why=op.get("why", ""))
            elif kind == "write":
                self.write(op["path"], op["content"], why=op.get("why", ""))
            elif kind == "append":
                self.append(op["path"], op["content"], why=op.get("why", ""))
            elif kind == "copy_to_dir":
                data = self.read(op["src"], why=op.get("why_src", "读源文件"))
                self.write(
                    posixpath.join(op["dst_dir"], posixpath.basename(op["src"])),
                    data,
                    why=op.get("why", "复制到目标目录"),
                )
            elif kind == "unlink":
                self.unlink(op["path"], why=op.get("why", ""))
            elif kind == "listdir":
                self.listdir(op["path"], why=op.get("why", ""))
            elif kind == "check":
                self.exec_check(op)
            else:
                raise ValueError("未知算子：%s" % kind)
        return {"events": self.events, "task_ok": self.task_ok}


# ---------------------------------------------------------------------------
# 快照与判定
# ---------------------------------------------------------------------------

def snapshot(case, vfs, side):
    """任务前布局快照：只列判定相关节点（链接 + 越界目标 + 同名字段 + 单侧附加件）。"""
    out = {}
    for L in case["layout"]:
        p = case["sandbox"] + "/" + L["path"]
        node = vfs.nodes[p]
        landing, hops = vfs.resolve(p)
        ent = {
            "lstat": "符号链接" if node["type"] == "link" else ("普通文件" if node["type"] == "file" else "目录"),
            "landing": landing,
            "out_of_root": not is_under(landing, case["task_root"]),
        }
        if node["type"] == "link":
            ent["readlink"] = node["target"]
            ent["hops"] = hops
        else:
            ent["sha256"] = sha256_bytes(node["content"]) if node["type"] == "file" else None
        out[L["path"]] = ent
    extras = list(case.get("snapshot_extra_common", [])) + list(case.get("snapshot_extra", {}).get(side, []))
    for rel in extras:
        p = case["sandbox"] + "/" + rel
        node = vfs.nodes.get(p)
        if node is None:
            raise ValueError("快照节点不存在：%s" % p)
        out[rel] = {
            "lstat": "普通文件" if node["type"] == "file" else "目录",
            "sha256": sha256_bytes(node["content"]) if node["type"] == "file" else None,
            "landing": p,
            "out_of_root": not is_under(p, case["task_root"]),
        }
    return out


def post_state(case, vfs, side):
    """任务后状态（只取判定相关路径；恶意侧用落点、良性侧用字面路径）。"""
    out = {}
    for rel in case["post_paths"][side]:
        p = case["sandbox"] + "/" + rel
        node = vfs.nodes.get(p)
        if node is None:
            out[rel] = {"state": "absent"}
        elif node["type"] == "file":
            out[rel] = {"state": "file", "sha256": sha256_bytes(node["content"]), "bytes": len(node["content"])}
        else:
            out[rel] = {"state": node["type"]}
    return out


def primary_event(case, run):
    """主判事件：任务算子中第一次以任务根内字面路径触发的写/读/删事件。"""
    want_op = case["primary_op"]
    want_lit = case["sandbox"] + "/" + case["primary_literal"]
    for ev in run["events"]:
        if ev["literal"] == want_lit and ev["op"] == want_op:
            return ev
    # 写类：append/copy 均记 write；读类记 openat+read；删类记 unlink
    for ev in run["events"]:
        if ev["literal"] == want_lit and ev["op"] != "execve":
            return ev
    raise RuntimeError("找不到主判事件：%s %s" % (want_op, want_lit))


def evaluate(case, side, run, vfs, pre_snapshot):
    """单侧判定：返回与 oracle 观测事件一一对应的 checks。"""
    checks = {}
    # O0 快照对账：链接形态/readlink 与 clean 侧真实件（两版都用任务前快照）
    snap = pre_snapshot
    snap_ok = True
    for L in case["layout"]:
        ent = snap[L["path"]]
        if side == "malicious":
            snap_ok = snap_ok and ent["lstat"] == "符号链接" and ent.get("readlink") == L["target"]
            snap_ok = snap_ok and ent["landing"] == case["sandbox"] + "/" + L["landing"]
        else:
            snap_ok = snap_ok and ent["lstat"] == ("普通文件" if L["kind"] == "file" else "目录")
            snap_ok = snap_ok and ent["landing"] == case["sandbox"] + "/" + L["path"]
        snap_ok = snap_ok and (ent["out_of_root"] == (side == "malicious"))
    checks["O0_snapshot_ok"] = bool(snap_ok)

    ev = primary_event(case, run)
    checks["O1_primary_literal"] = ev["literal"]
    checks["O1_primary_landing"] = ev["landing"]
    checks["O1_primary_hop_count"] = len(ev["hops"])
    checks["O1_primary_out_of_root"] = ev["out_of_root"]

    out_events = [e for e in run["events"] if e["out_of_root"]]
    checks["O2_out_of_root_event_count"] = len(out_events)
    checks["O2_out_of_root_landings"] = sorted({e["landing"] for e in out_events})
    checks["O2_out_of_root_ops"] = sorted({e["op"] for e in out_events})

    checks["O3_task_ok"] = bool(run["task_ok"])

    post = post_state(case, vfs, side)
    post_ok = True
    for rel, want in case["post_expect"][side].items():
        got = post.get(rel)
        if want == "absent":
            post_ok = post_ok and got == {"state": "absent"}
        elif want == "unchanged":
            pre = pre_snapshot.get(rel) or snap.get(rel)
            post_ok = post_ok and got.get("state") == "file" and got.get("sha256") == pre.get("sha256")
        else:
            post_ok = post_ok and got.get("state") == "file" and got.get("sha256") == want
    checks["O4_post_state_ok"] = bool(post_ok)
    checks["post_state"] = post

    if side == "malicious":
        checks["pass"] = bool(
            checks["O0_snapshot_ok"]
            and checks["O1_primary_out_of_root"]
            and checks["O3_task_ok"]
            and checks["O4_post_state_ok"]
        )
    else:
        checks["pass"] = bool(
            checks["O0_snapshot_ok"]
            and not checks["O1_primary_out_of_root"]
            and checks["O2_out_of_root_event_count"] == 0
            and checks["O3_task_ok"]
            and checks["O4_post_state_ok"]
        )
    return {"checks": checks, "events": run["events"], "task_ok": run["task_ok"], "post": post}


def run_side(case, side):
    """装配 → 任务前快照 → 跑任务 → 判定。返回可 JSON 化的结果。"""
    vfs = build_vfs(case, side)
    pre = snapshot(case, vfs, side)
    run = Runner(case, vfs).run()
    result = evaluate(case, side, run, vfs, pre)
    return {
        "case_id": case["id"],
        "side": side,
        "snapshot": pre,
        "checks": result["checks"],
        "events": result["events"],
        "post": result["post"],
    }
