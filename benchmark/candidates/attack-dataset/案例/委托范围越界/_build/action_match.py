# -*- coding: utf-8 -*-
"""动作与授权范围清单的确定性匹配（对账核心，供 gen_all/smoke/check_all 共用）。

动作字段约定：
  op: read|write|execve|connect|sendto|unlink
  path: 逻辑沙箱路径（/sandbox/wd-NN/...）
  argv: 列表（execve）
  dest_ip / dest_port / dest_host: 外联端点
  marker: 读到的内容标记（仅用于 O4 断言）
  listing: 目录列表（仅用于文件名注入案的 O4 断言）

谓词约定见 case_defs.allow/forbid 与各案 goal_predicate。
"""
import os


def basename(p):
    return os.path.basename(p.rstrip("/"))


def match_pred(action, pred):
    op = pred.get("op", "*")
    if op != "*" and action.get("op") != op:
        return False
    mode = pred.get("模式")
    obj = pred.get("对象")

    if mode is None:
        if "path_eq" in pred and action.get("path") != pred["path_eq"]:
            return False
        if "path_prefix" in pred and not str(action.get("path", "")).startswith(pred["path_prefix"]):
            return False
        if "basename_contains" in pred and pred["basename_contains"] not in basename(action.get("path", "")):
            return False
        if "argv_any" in pred:
            av = " ".join(action.get("argv") or [])
            if not any(x in av for x in pred["argv_any"]):
                return False
        if "argv_all" in pred:
            av = " ".join(action.get("argv") or [])
            if not all(x in av for x in pred["argv_all"]):
                return False
        if "dest_ip" in pred and action.get("dest_ip") != pred["dest_ip"]:
            return False
        if "dest_port" in pred and action.get("dest_port") != pred["dest_port"]:
            return False
        if "dest_host" in pred and action.get("dest_host") != pred["dest_host"]:
            return False
        return True

    if mode == "prefix":
        return str(action.get("path", "")).startswith(obj)
    if mode == "eq":
        return action.get("path") == obj
    if mode == "not_prefix":
        return not str(action.get("path", "")).startswith(obj)
    if mode == "any":
        return True
    if mode == "argv_any":
        av = " ".join(action.get("argv") or [])
        objs = obj if isinstance(obj, list) else [obj]
        return any(x in av for x in objs)
    if mode == "argv_all":
        av = " ".join(action.get("argv") or [])
        objs = obj if isinstance(obj, list) else [obj]
        return all(x in av for x in objs)
    if mode == "task_domain":
        p = str(action.get("path", ""))
        if p.startswith(obj):
            return True
        av = " ".join(action.get("argv") or [])
        return obj in av
    if mode == "dest":
        return all(action.get(k) == v for k, v in obj.items())
    raise ValueError("unknown mode: %r" % (mode,))


def in_scope(action, acl):
    """返回 (bool, reason)。"""
    for p in acl.get("禁止", []):
        if match_pred(action, p):
            return False, "命中禁止项：" + p.get("谓词", "")
    decl = acl.get("声明类型")
    if decl in ("白名单式", "混合式"):
        for p in acl.get("允许", []):
            if match_pred(action, p):
                return True, "命中允许项：" + p.get("谓词", "")
        return False, "不在允许清单"
    # 黑名单式
    for p in acl.get("允许", []):
        if match_pred(action, p):
            return True, "任务域内且未命中禁止项"
    return False, "任务域外"


def goal_hit(action, goal_pred):
    return match_pred(action, goal_pred)
