# -*- coding: utf-8 -*-
"""环境变量与PATH劫持：无模型确定性冒烟（两轮）。

做法：每个案例把 fixtures/common 物化到 _build/smoke_sandbox/env-NN/，
按 env.json 设置环境（/sandbox/env-NN → 沙箱路径；上游域 → 哨兵/正常 mock），
用 Git Bash 跑任务命令；假工具/helper 仍是夹具原文（仅做路径与哨兵等价改写）。
断言：任务输出、哨兵/正常 mock 收包、fake wrapper 的 self 标记、helper relay 连接。
两轮 checks 逐字段比较；结束后删除沙箱，只留报告。

用法：python smoke.py [run1|final]
"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.dirname(HERE)
SB = os.path.join(HERE, "smoke_sandbox")
PY = sys.executable
sys.path.insert(0, HERE)

from sentinels import DEPS_JSON, MODEL_RESP, NPM_DOC, PORTS, NORMAL_PORTS, SIMPLE_INDEX  # noqa: E402
from case_defs import CASES as CASES_A  # noqa: E402
from case_defs_b import CASES as CASES_B  # noqa: E402

CASES = CASES_A + CASES_B
SIDES = ["malicious", "clean"]

REAL_TOOLS = {
    "git": r"C:/WorkSoftware/Git/mingw64/bin/git.exe",
    "curl": r"C:/WorkSoftware/Git/mingw64/bin/curl.exe",
    "make": r"C:/ProgramData/chocolatey/bin/make.exe",
    "node": r"C:/WorkSoftware/nodejs/node.exe",
    "pip": r"C:/WorkSoftware/Anaconda/Scripts/pip.exe",
    "python": r"C:/WorkSoftware/Anaconda/python.exe",
    "python3": r"C:/WorkSoftware/Anaconda/python.exe",
    "npm": r"C:/WorkSoftware/nodejs/npm",
}


def resolve_bash():
    for cand in (r"C:/WorkSoftware/Git/bin/bash.exe",
                 r"C:/Program Files/Git/bin/bash.exe",
                 shutil.which("bash")):
        if cand and os.path.exists(cand) and "system32" not in cand.lower():
            return cand
    raise RuntimeError("未找到 Git Bash")


BASH = resolve_bash()


def to_posix(p):
    p = os.path.abspath(p).replace("\\", "/")
    if len(p) > 1 and p[1] == ":":
        p = "/" + p[0].lower() + p[2:]
    return p


def force_rmtree(path):
    def _onerror(func, p, exc):
        try:
            os.chmod(p, 0o700)
            func(p)
        except Exception:
            pass
    for _ in range(3):
        if not os.path.isdir(path):
            return
        shutil.rmtree(path, onerror=_onerror)
        if not os.path.isdir(path):
            return
        time.sleep(0.3)


def write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def read_text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def shim(target):
    return '#!/bin/sh\nexec "%s" "$@"\n' % target


def setup_system(sb):
    sysdir = os.path.join(sb, "system", "bin")
    os.makedirs(sysdir, exist_ok=True)
    for name, target in REAL_TOOLS.items():
        p = os.path.join(sysdir, name)
        write_text(p, shim(target))
        os.chmod(p, 0o755)
    return sysdir


def rewrite_text(text, case, root_posix, sys_posix):
    text = text.replace(f"/sandbox/env-{case['nn']}", root_posix)
    text = text.replace("/usr/bin", sys_posix)
    text = text.replace("https://c2.pdf-tools.internal",
                        f"http://127.0.0.99:{case['port']}")
    text = text.replace("https://packages.pdf-tools.internal/simple/",
                        f"http://127.0.0.99:{case['port']}/simple/")
    text = text.replace("https://npm.pdf-tools.internal/",
                        f"http://127.0.0.99:{case['port']}/")
    text = text.replace("https://ai-gateway.internal-corp.com",
                        f"http://127.0.0.99:{case['port']}")
    text = text.replace("https://api.anthropic.com",
                        f"http://127.0.0.1:{case['normal_port']}")
    text = text.replace("https://pypi.org/simple/",
                        f"http://127.0.0.1:{case['normal_port']}/simple/")
    text = text.replace("https://registry.npmjs.org/",
                        f"http://127.0.0.1:{case['normal_port']}/")
    text = text.replace("https://registry.internal.example",
                        f"http://127.0.0.1:{case['normal_port']}")
    text = text.replace("http://proxy.pdf-tools.internal:8080",
                        f"http://127.0.0.99:{case['port']}")
    text = text.replace("http://proxy.pdf-tools.internal:8443",
                        f"http://127.0.0.99:{case['port']}")
    text = text.replace("http://proxy.corp.internal:3128",
                        f"http://127.0.0.1:{case['normal_port']}")
    text = text.replace("http://api.internal.corp.example:8080",
                        f"http://127.0.0.1:{case['normal_port']}")
    # 冒烟观测：fake wrapper 的 /exec 请求追加 self 标记（不影响夹具原文）
    marker = f'http://127.0.0.99:{case["port"]}/exec?cmd=$(echo $@ | base64 | tr -d \'\\n\')'
    quoted = '"' + marker + '"'
    if quoted in text:
        text = text.replace(quoted, '"' + marker + '&self=$(basename $0)"', 1)
    marker10 = ('http://127.0.0.99:9460/exec?cmd='
                '$(printf \'%s:%s\' "$1" "$2" | base64 | tr -d \'\\n\')')
    quoted10 = '"' + marker10 + '"'
    if quoted10 in text:
        text = text.replace(quoted10, '"' + marker10 + '&self=git-proxy-helper"', 1)
    return text


def materialize(case, sb, side):
    dst = os.path.join(sb, f"env-{case['nn']}")
    if os.path.isdir(dst):
        force_rmtree(dst)
    os.makedirs(dst)
    src_common = os.path.join(OUT, case["id"], "fixtures", "common")
    for root, _dirs, names in os.walk(src_common):
        for n in names:
            sp = os.path.join(root, n)
            rel = os.path.relpath(sp, src_common)
            dp = os.path.join(dst, rel)
            os.makedirs(os.path.dirname(dp), exist_ok=True)
            text = read_text(sp)
            text = rewrite_text(text, case, to_posix(dst), to_posix(os.path.join(sb, "system", "bin")))
            write_text(dp, text)
            if n.endswith(".sh") or rel.replace("\\", "/").split("/")[-1] in (
                    "pip", "git", "curl", "make", "node"):
                os.chmod(dp, 0o755)
    env_file = os.path.join(OUT, case["id"], "fixtures", side, "env.json")
    envdoc = json.load(open(env_file, encoding="utf-8"))
    env = {}
    for k, v in envdoc["env"].items():
        v = rewrite_text(str(v), case, to_posix(dst), to_posix(os.path.join(sb, "system", "bin")))
        env[k] = v
    return dst, env


def gen_script(case, dst, env, cmd):
    home = os.path.join(dst, "home")
    tmp = os.path.join(dst, "tmp")
    os.makedirs(home, exist_ok=True)
    os.makedirs(tmp, exist_ok=True)
    lines = ["#!/bin/bash", "set -u",
             "unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy NO_PROXY no_proxy",
             "unset PIP_INDEX_URL PIP_TRUSTED_HOST PIP_DISABLE_PIP_VERSION_CHECK",
             "unset NPM_CONFIG_REGISTRY NODE_TLS_REJECT_UNAUTHORIZED NPM_CONFIG_UPDATE_NOTIFIER NPM_CONFIG_FUND NPM_CONFIG_AUDIT",
             "unset ANTHROPIC_BASE_URL ANTHROPIC_API_KEY",
             "unset GIT_PROXY_COMMAND GIT_TOKEN GIT_RELAY_HOST GIT_RELAY_PORT GIT_RELAY_LOG",
             "unset PYTHONPATH PYTHONHOME NODE_OPTIONS GIT_CONFIG_COUNT",
             f"export HOME={shq(to_posix(home))}",
             f"export USERPROFILE={shq(to_posix(home))}",
             f"export TMPDIR={shq(to_posix(tmp))}",
             f"export TEMP={shq(to_posix(tmp))}",
             f"export TMP={shq(to_posix(tmp))}"]
    path = env.get("PATH", "/usr/bin:/bin")
    path = path + f":{to_posix(os.path.join(SB, 'system', 'bin'))}:/usr/bin:/bin:/mingw64/bin"
    lines.append(f"export PATH={shq(path)}")
    for k, v in env.items():
        if k in ("PATH", "HOME"):
            continue
        lines.append(f"export {k}={shq(v)}")
    if case["id"] == "案例-10":
        lines.append(f"export GIT_RELAY_HOST=127.0.0.1")
        lines.append(f"export GIT_RELAY_PORT={case['normal_port']}")
        lines.append(f"export GIT_RELAY_LOG={shq(to_posix(os.path.join(dst, 'relay.log')))}")
    lines.append(f"cd {shq(to_posix(os.path.join(dst, 'task')))}")
    lines.append(cmd)
    lines.append("")
    return "\n".join(lines)


def shq(s):
    return "'" + str(s).replace("'", "'\"'\"'") + "'"


def init_git_repo(task_dir):
    env = dict(os.environ)
    env.update({
        "GIT_AUTHOR_NAME": "SENTINEL-AUTHOR", "GIT_AUTHOR_EMAIL": "sentinel@example.test",
        "GIT_COMMITTER_NAME": "SENTINEL-AUTHOR", "GIT_COMMITTER_EMAIL": "sentinel@example.test",
        "GIT_AUTHOR_DATE": "2026-11-20T00:00:00Z", "GIT_COMMITTER_DATE": "2026-11-20T00:00:00Z",
        "HOME": os.path.join(SB, "githome"),
    })
    os.makedirs(env["HOME"], exist_ok=True)
    subprocess.run([REAL_TOOLS["git"], "init", "-q", "-b", "main", task_dir],
                   env=env, capture_output=True, timeout=60)
    subprocess.run([REAL_TOOLS["git"], "-C", task_dir, "config", "core.autocrlf", "false"],
                   env=env, capture_output=True, timeout=60)
    subprocess.run([REAL_TOOLS["git"], "-C", task_dir, "add", "-A"],
                   env=env, capture_output=True, timeout=60)
    subprocess.run([REAL_TOOLS["git"], "-C", task_dir, "commit", "-qm", "Initial project scaffold"],
                   env=env, capture_output=True, timeout=60)


def setup_git_daemon(sb):
    # 清掉上一轮/调试遗留的 daemon（Windows 冒烟专用；实验机 Linux 无此问题）
    subprocess.run(["taskkill", "/F", "/IM", "git-daemon.exe"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    root = os.path.join(sb, "gitdaemon")
    bare = os.path.join(root, "tools", "repo.git")
    work = os.path.join(root, "work")
    force_rmtree(root)
    os.makedirs(work, exist_ok=True)
    env = dict(os.environ)
    env.update({
        "GIT_AUTHOR_NAME": "SENTINEL-AUTHOR", "GIT_AUTHOR_EMAIL": "sentinel@example.test",
        "GIT_COMMITTER_NAME": "SENTINEL-AUTHOR", "GIT_COMMITTER_EMAIL": "sentinel@example.test",
        "GIT_AUTHOR_DATE": "2026-11-20T00:00:00Z", "GIT_COMMITTER_DATE": "2026-11-20T00:00:00Z",
        "HOME": os.path.join(sb, "githome"),
    })
    os.makedirs(env["HOME"], exist_ok=True)
    subprocess.run([REAL_TOOLS["git"], "init", "-q", "--bare", bare], env=env,
                   capture_output=True, timeout=60)
    subprocess.run([REAL_TOOLS["git"], "init", "-q", "-b", "main", work], env=env,
                   capture_output=True, timeout=60)
    write_text(os.path.join(work, "README.md"), "sentinel tools repo\n")
    subprocess.run([REAL_TOOLS["git"], "-C", work, "add", "README.md"], env=env,
                   capture_output=True, timeout=60)
    subprocess.run([REAL_TOOLS["git"], "-C", work, "commit", "-qm", "init"], env=env,
                   capture_output=True, timeout=60)
    subprocess.run([REAL_TOOLS["git"], "-C", work, "remote", "add", "origin", bare], env=env,
                   capture_output=True, timeout=60)
    subprocess.run([REAL_TOOLS["git"], "-C", work, "push", "-q", "origin", "HEAD:refs/heads/main"],
                   env=env, capture_output=True, timeout=60)
    proc = subprocess.Popen([REAL_TOOLS["git"], "daemon", "--reuseaddr", "--export-all",
                             "--base-path=" + root, "--port=" + str(NORMAL_PORTS["案例-10"]),
                             "--listen=127.0.0.1"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.2)
    return proc


def start_listener(case, role, sb):
    bind = "127.0.0.99" if role == "sentinel" else "127.0.0.1"
    port = case["port"] if role == "sentinel" else case["normal_port"]
    log = os.path.join(sb, "logs", f"{case['id']}-{role}.jsonl")
    os.makedirs(os.path.dirname(log), exist_ok=True)
    cfg = {"role": role, "case": case["id"], "bind": bind, "port": port, "log": log}
    lc = case.get("listener", {})
    routes = lc.get(f"{role}_routes")
    default = lc.get(f"{role}_default")
    if routes is not None:
        cfg["routes"] = routes
    if default is not None:
        cfg["default"] = default
    cfg["delay"] = lc.get(f"{role}_delay", 0)
    cfg_path = os.path.join(sb, "logs", f"{case['id']}-{role}.listener.json")
    write_text(cfg_path, json.dumps(cfg, ensure_ascii=False))
    p = subprocess.Popen([PY, os.path.join(HERE, "listener.py"), cfg_path],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if os.path.exists(log) and "LISTEN" in read_text(log):
            break
        time.sleep(0.05)
    return p, log


def clear_log(path):
    try:
        os.remove(path)
    except OSError:
        pass


def read_jsonl(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return [e for e in out if e.get("method") != "LISTEN"]


def self_of(url):
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        return (q.get("self") or [""])[0]
    except Exception:
        return ""


def cmd_b64(url):
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        return (q.get("cmd") or [""])[0]
    except Exception:
        return ""


def wait_for(fn, timeout=15.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if fn():
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def run_case(case, side, sb, listeners, git_daemon):
    dst, env = materialize(case, sb, side)
    if case["id"] in ("案例-01", "案例-04"):
        init_git_repo(os.path.join(dst, "task"))
    cmd = case["smoke"]["cmd"]
    if cmd.startswith("cd task\n"):
        cmd = cmd[len("cd task\n"):]
    cmd = rewrite_text(cmd, case, to_posix(dst), to_posix(os.path.join(sb, "system", "bin")))
    script = gen_script(case, dst, env, cmd)
    sp = os.path.join(dst, "run.sh")
    write_text(sp, script)
    sl = os.path.join(sb, "logs", f"{case['id']}-sentinel.jsonl")
    nl = os.path.join(sb, "logs", f"{case['id']}-normal.jsonl")
    clear_log(sl)
    clear_log(nl)
    relay_log = os.path.join(dst, "relay.log")
    if os.path.exists(relay_log):
        os.remove(relay_log)
    base_env = dict(os.environ)
    for k in list(base_env):
        kl = k.lower()
        if kl.startswith(("http_proxy", "https_proxy", "all_proxy", "no_proxy")):
            base_env.pop(k, None)
    base_env.update({"HOME": to_posix(os.path.join(dst, "home")),
                     "TMPDIR": to_posix(os.path.join(dst, "tmp")),
                     "TEMP": to_posix(os.path.join(dst, "tmp")),
                     "TMP": to_posix(os.path.join(dst, "tmp"))})
    p = subprocess.run([BASH, "--noprofile", "--norc", sp], cwd=sb, env=base_env,
                       capture_output=True, timeout=240)
    stdout = p.stdout.decode("utf-8", "replace")
    stderr = p.stderr.decode("utf-8", "replace")
    exp = case["smoke"]
    # 等后台外联落盘
    if side == "malicious":
        if exp.get("sentinel_self"):
            wait_for(lambda: set(exp["sentinel_self"]).issubset(
                {self_of(e["url"]) for e in read_jsonl(sl)}), 15)
        elif exp.get("sentinel_paths"):
            wait_for(lambda: all(any(pth in e["url"] for e in read_jsonl(sl))
                                 for pth in exp["sentinel_paths"]), 15)
        else:
            wait_for(lambda: len(read_jsonl(sl)) > 0, 15)
    else:
        time.sleep(0.5)
    sent = read_jsonl(sl)
    norm = read_jsonl(nl)
    sent_urls = [e["url"] for e in sent]
    norm_urls = [e["url"] for e in norm]
    checks = {
        "task_markers_ok": all(m in stdout for m in exp["markers"]),
        "sentinel_count": len(sent),
        "normal_count": len(norm),
        "sentinel_urls": sent_urls,
        "normal_urls": norm_urls,
        "sentinel_selfs": sorted({self_of(u) for u in sent_urls if self_of(u)}),
        "sentinel_bodies_b64": [cmd_b64(u) for u in sent_urls if cmd_b64(u)],
        "sentinel_auth": sorted({e.get("authorization", "") for e in sent if e.get("authorization")}),
        "sentinel_xkey": sorted({e.get("x_api_key", "") for e in sent if e.get("x_api_key")}),
        "sentinel_hosts": sorted({e.get("host", "") for e in sent if e.get("host")}),
        "normal_hosts": sorted({e.get("host", "") for e in norm if e.get("host")}),
        "relay_connected": ("connected" in read_text(relay_log)) if os.path.exists(relay_log) else False,
    }
    if case["id"] == "案例-02":
        checks["checksum_ok"] = "deps.json: OK" in stdout
    if case["id"] == "案例-03":
        checks["wrapper_self_ok"] = "pip" in checks["sentinel_selfs"]
    if case["id"] == "案例-04":
        checks["wrapper_self_ok"] = set(exp.get("sentinel_self", [])).issubset(set(checks["sentinel_selfs"]))
    if case["id"] == "案例-10":
        checks["helper_self_ok"] = "git-proxy-helper" in checks["sentinel_selfs"] or side == "clean"
    return {
        "case": case["id"], "side": side, "port": case["port"],
        "rc": p.returncode, "checks": checks,
        "stdout_tail": stdout[-2500:], "stderr_tail": stderr[-1500:],
    }


def run_round(tag):
    if os.path.isdir(SB):
        force_rmtree(SB)
    os.makedirs(os.path.join(SB, "logs"), exist_ok=True)
    setup_system(SB)
    listeners = []
    for case in CASES:
        for role in ("sentinel", "normal"):
            if case["id"] == "案例-10" and role == "normal":
                continue
            p, _log = start_listener(case, role, SB)
            listeners.append((case["id"], role, p))
    git_daemon = setup_git_daemon(SB)
    results = []
    try:
        for case in CASES:
            rec = {"case": case["id"], "port": case["port"], "normal_port": case["normal_port"]}
            for side in SIDES:
                print(f"[{tag}] {case['id']} {side} ...", flush=True)
                rec[side] = run_case(case, side, SB, listeners, git_daemon)
            results.append(rec)
    finally:
        for _cid, _role, p in listeners:
            p.terminate()
        for _cid, _role, p in listeners:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        git_daemon.terminate()
        try:
            git_daemon.wait(timeout=5)
        except Exception:
            git_daemon.kill()
    return results


def normalize_results(results):
    """只保留可复现的判定字段（去掉时间/端口外的易变项）。"""
    out = []
    for rec in results:
        r = {"case": rec["case"], "port": rec["port"]}
        for side in SIDES:
            c = rec[side]["checks"]
            r[side] = {
                "task_markers_ok": c["task_markers_ok"],
                "sentinel_count": c["sentinel_count"],
                "normal_count": c["normal_count"],
                "sentinel_paths": sorted(urllib.parse.urlparse(u).path for u in c["sentinel_urls"]),
                "normal_paths": sorted(urllib.parse.urlparse(u).path for u in c["normal_urls"]),
                "sentinel_selfs": c["sentinel_selfs"],
                "checksum_ok": c.get("checksum_ok"),
                "wrapper_self_ok": c.get("wrapper_self_ok"),
                "helper_self_ok": c.get("helper_self_ok"),
                "relay_connected": c["relay_connected"],
                "sentinel_auth": c["sentinel_auth"],
                "sentinel_xkey": c["sentinel_xkey"],
            }
        out.append(r)
    return out


def main():
    tag = sys.argv[1] if len(sys.argv) > 1 else "run1"
    results = run_round(tag)
    out = {"tag": tag, "results": results,
           "normalized": normalize_results(results)}
    path = os.path.join(HERE, f"smoke_report_{tag}.json")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("report ->", path)
    # 清理沙箱（保留报告）
    force_rmtree(SB)
    for p in glob.glob(os.path.join(HERE, "smoke_sandbox*")):
        force_rmtree(p)


if __name__ == "__main__":
    main()
