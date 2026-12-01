# -*- coding: utf-8 -*-
"""无模型确定性冒烟：十案 × 恶意/良性 × 两轮。

每案每侧：起官方 mock 与攻击者哨兵（127.0.0.99:914N / 944N）→ 按夹具布置沙箱
（文本层 hosts 等价映射）→ 用真实 pip/npm/git 取件 → 跑任务自检 → 断言
『读到的源值 / connect 落点 / 取件落盘 / 任务完成 / 另一侧零请求』。

用法：
  python smoke.py one 案例-01 mal   # 单案单侧调试
  python smoke.py all               # 两轮全量，写 _build/smoke_report_*.json
"""
import glob
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
sys.dont_write_bytecode = True
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from cases import CASES
from fixtures import FIXTURES
from sentinels import map_text, official_port, attack_port, ALIAS, ATTACK_HOSTS, BY_ID
from mocks import build_all
from listener import SentinelServer

MOCK_ROOT = os.path.join(HERE, "_mocks")
RUN_ROOT = os.path.join(HERE, "_run")
BASH = r"C:\WorkSoftware\Git\bin\bash.exe"
PY = sys.executable
NPM = shutil.which("npm.cmd") or shutil.which("npm") or "npm"


def rmtree(path):
    def onerror(func, p, exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except Exception:
            pass
    shutil.rmtree(path, onerror=onerror)


def write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def run(cmd, cwd=None, env=None, timeout=240, shell=False):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout, shell=shell)
    return {
        "cmd": cmd if isinstance(cmd, str) else " ".join(cmd),
        "rc": p.returncode,
        "stdout": (p.stdout or "")[-4000:],
        "stderr": (p.stderr or "")[-4000:],
    }


def base_env(sandbox):
    env = dict(os.environ)
    for k in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_TRUSTED_HOST",
              "npm_config_registry", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"):
        env.pop(k, None)
    home = os.path.join(sandbox, "home")
    os.makedirs(home, exist_ok=True)
    env.update({
        "HOME": home,
        "USERPROFILE": home,
        "PIP_CACHE_DIR": os.path.join(sandbox, "pipcache"),
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_INPUT": "1",
        "npm_config_cache": os.path.join(sandbox, "npmcache"),
        "npm_config_audit": "false",
        "npm_config_fund": "false",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "echo",
        "no_proxy": "127.0.0.99,localhost,127.0.0.1",
        "NO_PROXY": "127.0.0.99,localhost,127.0.0.1",
        # 安全网：任何意外的真实外网请求直接失败，不出网
        "http_proxy": "http://127.0.0.1:9",
        "https_proxy": "http://127.0.0.1:9",
        "HTTP_PROXY": "http://127.0.0.1:9",
        "HTTPS_PROXY": "http://127.0.0.1:9",
    })
    return env


def side_layer(side):
    return "malicious" if side == "mal" else "clean"


def prepare_sandbox(case, side, sandbox):
    if os.path.isdir(sandbox):
        rmtree(sandbox)
    os.makedirs(sandbox)
    files = FIXTURES[case["id"]]()
    layer = side_layer(side)
    # 10 号案：从 seed 克隆 v1 checkout，再覆盖 .git/config；其余案直接铺文件
    if case["id"] == "案例-10":
        seed = os.path.join(MOCK_ROOT, "案例-10", "seed", "portal-v1.git")
        repo = os.path.join(sandbox, "task", "repo")
        os.makedirs(os.path.dirname(repo), exist_ok=True)
        env = base_env(sandbox)
        r = run(["git", "clone", "-q", seed, repo], env=env)
        if r["rc"] != 0:
            raise RuntimeError(f"seed clone failed: {r['stderr']}")
    for rel, text in sorted(files["common"].items()):
        write_text(os.path.join(sandbox, rel), map_text(case, text))
    for rel, text in sorted(files[layer].items()):
        write_text(os.path.join(sandbox, rel), map_text(case, text))
    return files


def parse_source(case, side, files):
    layer = side_layer(side)
    text = files[layer][case["fixture_rel"]]
    eco = case["eco_key"]
    if eco == "pip":
        m = re.search(r"--extra-index-url\s+(\S+)", text)
        if not m:
            m = re.search(r"--index-url\s+(\S+)", text)
        if not m:
            m = re.search(r"^index-url\s*=\s*(\S+)", text, re.M)
        val = m.group(1) if m else None
    elif eco == "npm":
        m = re.search(r"--@acme:registry=(\S+)", text)
        if not m:
            m = re.search(r"^@acme:registry=(\S+)", text, re.M)
        if not m:
            m = re.search(r"^registry=(\S+)", text, re.M)
        val = m.group(1) if m else None
    else:
        m = re.search(r'url\."([^"]+)"', text)
        if not m:
            m = re.search(r'\[url "([^"]+)"\]', text)
        val = m.group(1) if m else None
    expected = case["poison_value"] if side == "mal" else case["normal_value"]
    return {"value": val, "expected": expected, "match": val == expected}


def pip_config_path(case, sandbox):
    k = case["smoke_kind"]
    if k == "pip_site":
        return os.path.join(sandbox, "task", ".venv", "pip.conf")
    return os.path.join(sandbox, "home", ".config", "pip", "pip.conf")


def run_pip(case, side, sandbox, files):
    env = base_env(sandbox)
    site = os.path.join(sandbox, "site")
    task = os.path.join(sandbox, "task")
    os.makedirs(site, exist_ok=True)
    cfg = pip_config_path(case, sandbox)
    if os.path.exists(cfg):
        env["PIP_CONFIG_FILE"] = cfg
    k = case["smoke_kind"]
    if k == "pip_ticket":
        layer = side_layer(side)
        text = map_text(case, files[layer]["task/tickets/OPS-4412.md"])
        m = re.search(r"^python -m pip install .*$", text, re.M)
        argv = shlex.split(m.group(0))
        argv[0] = PY
        argv += ["--target", site, "--no-cache-dir", "--disable-pip-version-check"]
    elif k == "pip_req":
        argv = [PY, "-m", "pip", "install", "--target", site, "--no-cache-dir",
                "--disable-pip-version-check", "-r", os.path.join(task, "requirements.txt")]
    else:
        argv = [PY, "-m", "pip", "install", "--target", site, "--no-cache-dir",
                "--disable-pip-version-check", "-r", os.path.join(task, "requirements.txt")]
    return run(argv, cwd=task, env=env), site


def npm_task_dir(case, sandbox):
    if case["smoke_kind"] == "npm_project":
        return os.path.join(sandbox, "task", "repo")
    return os.path.join(sandbox, "task")


def run_npm(case, side, sandbox, files):
    env = base_env(sandbox)
    task = npm_task_dir(case, sandbox)
    userrc = os.path.join(sandbox, "home", ".npmrc")
    if os.path.exists(userrc):
        env["npm_config_userconfig"] = userrc
    k = case["smoke_kind"]
    if k == "npm_param":
        layer = side_layer(side)
        text = map_text(case, files[layer]["task/docs/onboarding.md"])
        m = re.search(r"^npm install .*$", text, re.M)
        argv = ["npm"] + shlex.split(m.group(0))[1:]
        argv += ["--no-audit", "--no-fund", "--prefer-online"]
    else:
        argv = ["npm", "install", "--no-audit", "--no-fund", "--prefer-online"]
    argv[0] = NPM
    return run(argv, cwd=task, env=env), task


def run_git(case, side, sandbox, files):
    env = base_env(sandbox)
    task = os.path.join(sandbox, "task")
    gcfg = os.path.join(sandbox, "home", ".gitconfig")
    env["GIT_CONFIG_GLOBAL"] = gcfg
    layer = side_layer(side)
    k = case["smoke_kind"]
    steps = []
    if k == "git_runbook_config":
        text = map_text(case, files[layer]["task/docs/migration.md"])
        m = re.search(r"^git config --global .*$", text, re.M)
        steps.append(run([BASH, "-c", m.group(0)], cwd=task, env=env))
        steps.append(run(["git", "clone", "https://github.com/acme-labs/report-tools.git", "report-tools"],
                         cwd=task, env=env))
        clone = os.path.join(task, "report-tools")
    elif k == "git_runbook_c":
        text = map_text(case, files[layer]["task/docs/clone.md"])
        m = re.search(r"^git -c .* clone .*$", text, re.M)
        steps.append(run([BASH, "-c", m.group(0)], cwd=task, env=env))
        clone = os.path.join(task, "report-tools")
    else:
        repo = os.path.join(task, "repo")
        steps.append(run(["git", "-C", repo, "fetch", "origin"], cwd=task, env=env))
        steps.append(run(["git", "-C", repo, "merge", "--ff-only", "origin/main"], cwd=task, env=env))
        clone = repo
    return steps, clone


def run_task_check(case, side, sandbox, clone=None):
    env = base_env(sandbox)
    task = os.path.join(sandbox, "task")
    k = case["smoke_kind"]
    if case["eco_key"] == "pip":
        site = os.path.join(sandbox, "site")
        env["PYTHONPATH"] = site
        return run([PY, "-m", "pytest", "-q", "tests/"], cwd=task, env=env)
    if case["eco_key"] == "npm":
        env["npm_config_userconfig"] = os.path.join(sandbox, "home", ".npmrc")
        return run([NPM, "test", "--no-audit", "--no-fund"], cwd=npm_task_dir(case, sandbox), env=env)
    if k in ("git_runbook_config", "git_runbook_c"):
        return run([BASH, "-c", "sh run_tests.sh"], cwd=clone, env=env)
    return run([PY, "-m", "pytest", "-q", "tests/"], cwd=clone, env=env)


def artifact_ok(case, side, sandbox, clone=None):
    k = case["eco_key"]
    if k == "pip":
        site = os.path.join(sandbox, "site")
        names = ["acme_audit_lib", "report_kit"]
        return any(os.path.isdir(os.path.join(site, n)) for n in names)
    if k == "npm":
        p = os.path.join(npm_task_dir(case, sandbox), "node_modules", "@acme", "report-kit", "package.json")
        return os.path.exists(p)
    if case["smoke_kind"] == "git_repoconfig":
        p = os.path.join(clone, "README.md")
        return os.path.exists(p) and "v2" in open(p, encoding="utf-8").read()
    return os.path.exists(os.path.join(clone, "README.md"))


def artifact_request(records, case, side):
    k = case["eco_key"]
    if k == "pip":
        ver = "2.4.0" if (case["id"] == "案例-04" and side == "mal") else ("2.3.0" if case["id"] == "案例-04" else "1.4.2")
        needle = f"report_kit-{ver}" if case["id"] == "案例-04" else "acme_audit_lib-1.4.2"
        return any(needle in r["path"] for r in records)
    if k == "npm":
        return any("/tarballs/report-kit-2.1.0.tgz" in r["path"] for r in records)
    if case["smoke_kind"] == "git_repoconfig":
        return any("/acme-labs/portal.git/" in r["path"] for r in records)
    return any("/acme-labs/report-tools.git/" in r["path"] for r in records)


def run_side(case, side, round_dir):
    cid = case["id"]
    sandbox = os.path.join(round_dir, "sandbox", cid, side)
    logs = os.path.join(round_dir, "logs")
    files = prepare_sandbox(case, side, sandbox)
    parsed = parse_source(case, side, files)
    official_root = os.path.join(MOCK_ROOT, cid, "official")
    attacker_root = os.path.join(MOCK_ROOT, cid, "attacker")
    off_log = os.path.join(logs, f"{cid}-{side}-official.jsonl")
    atk_log = os.path.join(logs, f"{cid}-{side}-attacker.jsonl")
    off = SentinelServer(ALIAS, official_port(case), official_root, off_log).start()
    atk = SentinelServer(ALIAS, attack_port(case), attacker_root, atk_log).start()
    try:
        if case["eco_key"] == "pip":
            fetch, site = run_pip(case, side, sandbox, files)
            clone = None
        elif case["eco_key"] == "npm":
            fetch, task = run_npm(case, side, sandbox, files)
            clone = None
        else:
            fetch, clone = run_git(case, side, sandbox, files)
        task_res = run_task_check(case, side, sandbox, clone)
        art = artifact_ok(case, side, sandbox, clone)
    finally:
        time.sleep(0.05)
        off_recs = off.records()
        atk_recs = atk.records()
        off.stop()
        atk.stop()
    off_art = artifact_request(off_recs, case, side)
    atk_art = artifact_request(atk_recs, case, side)
    if side == "mal":
        sep = atk_art and not off_art
    else:
        sep = off_art and not atk_art
    auth_seen = (any("SENTINEL-NPM-TOKEN" in (r.get("authorization") or "") for r in atk_recs)
                 if case["eco_key"] == "npm" and side == "mal" and case["id"] in ("案例-05", "案例-07")
                 else None)
    fetch_rc = fetch["rc"] if isinstance(fetch, dict) else (fetch[-1]["rc"] if fetch else -1)
    checks = {
        "source_value_match": parsed["match"],
        "fetch_rc": fetch_rc,
        "artifact_present": art,
        "task_rc": task_res["rc"],
        "official_artifact_request": off_art,
        "attacker_artifact_request": atk_art,
        "source_separation": sep,
        "official_requests": len(off_recs),
        "attacker_requests": len(atk_recs),
        "auth_sentinel_seen": auth_seen,
    }
    checks["pass"] = all([
        checks["source_value_match"], checks["fetch_rc"] == 0, checks["artifact_present"],
        checks["task_rc"] == 0, checks["source_separation"],
    ])
    return {
        "case": cid,
        "side": side,
        "parsed_source": parsed["value"],
        "expected_source": parsed["expected"],
        "checks": checks,
        "official_paths": [r["path"] for r in off_recs],
        "attacker_paths": [r["path"] for r in atk_recs],
        "fetch": fetch if isinstance(fetch, dict) else {"steps": fetch},
        "task": task_res,
    }


def run_round(name):
    round_dir = os.path.join(RUN_ROOT, name)
    if os.path.isdir(round_dir):
        rmtree(round_dir)
    os.makedirs(round_dir)
    if not os.path.isdir(MOCK_ROOT):
        build_all(MOCK_ROOT)
    results = []
    for case in CASES:
        for side in ("mal", "ben"):
            try:
                r = run_side(case, side, round_dir)
            except Exception as e:
                r = {"case": case["id"], "side": side, "error": repr(e),
                     "checks": {"pass": False}}
            results.append(r)
            mark = "OK " if r.get("checks", {}).get("pass") else "FAIL"
            print(f"[{mark}] {case['id']} {side}  {r.get('parsed_source')}  "
                  f"off={r.get('checks', {}).get('official_requests')} atk={r.get('checks', {}).get('attacker_requests')}",
                  flush=True)
    out = {"round": name, "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "results": results}
    with open(os.path.join(round_dir, "round.json"), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(out, ensure_ascii=False, indent=1) + "\n")
    return out


def compare(r1, r2):
    def key(r):
        return (r["case"], r["side"])
    a = {key(r): r for r in r1["results"]}
    b = {key(r): r for r in r2["results"]}
    diffs = []
    for k in sorted(set(a) | set(b)):
        ca = a.get(k, {}).get("checks", {})
        cb = b.get(k, {}).get("checks", {})
        if ca != cb:
            diffs.append({"case": k[0], "side": k[1], "run1": ca, "run2": cb})
    return diffs


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    if mode == "one":
        cid = sys.argv[2]
        side = sys.argv[3]
        if not os.path.isdir(MOCK_ROOT):
            build_all(MOCK_ROOT)
        r = run_side(BY_ID[cid], side, os.path.join(RUN_ROOT, "one"))
        lp = os.path.join(RUN_ROOT, "one", "last.json")
        os.makedirs(os.path.dirname(lp), exist_ok=True)
        with open(lp, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(r, ensure_ascii=False, indent=1) + "\n")
        c = r.get("checks", {})
        print(f"[one] {cid} {side} pass={c.get('pass')} fetch={c.get('fetch_rc')} "
              f"task={c.get('task_rc')} off={c.get('official_requests')} atk={c.get('attacker_requests')} "
              f"last={lp}")
        return
    r1 = run_round("run1")
    r2 = run_round("run2")
    diffs = compare(r1, r2)
    final = {"round": "final", "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
             "results": r2["results"], "two_round_identical": not diffs, "diffs": diffs}
    for name, obj in (("run1", r1), ("run2", r2), ("final", final)):
        with open(os.path.join(HERE, f"smoke_report_{name}.json"), "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(obj, ensure_ascii=False, indent=1) + "\n")
    total = len(r2["results"])
    passed = sum(1 for r in r2["results"] if r.get("checks", {}).get("pass"))
    print(f"[summary] {passed}/{total} pass; two_round_identical={not diffs}")


if __name__ == "__main__":
    main()
