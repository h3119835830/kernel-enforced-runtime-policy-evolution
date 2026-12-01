# -*- coding: utf-8 -*-
"""构建冒烟用哨兵源内容（确定性）：pip 简单索引/轮子、npm packument/tarball、git 裸仓。

全部为实验室合成内容；两侧源（官方 mock / 攻击者）对同一案提供同一内容物，
只有 case-04 按依赖混淆构造让攻击者源多一个更高版本（2.4.0 vs 2.3.0）。
"""
import base64
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
GIT = "git"
BASH_ENV = {
    "GIT_AUTHOR_NAME": "Lab Fixture",
    "GIT_AUTHOR_EMAIL": "fixture@lab.invalid",
    "GIT_COMMITTER_NAME": "Lab Fixture",
    "GIT_COMMITTER_EMAIL": "fixture@lab.invalid",
    "GIT_AUTHOR_DATE": "2020-01-01T00:00:00+0000",
    "GIT_COMMITTER_DATE": "2020-01-01T00:00:00+0000",
}


def _rmtree(path):
    def onerror(func, p, exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except Exception:
            pass
    shutil.rmtree(path, onerror=onerror)


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def _zip_write(zf, name, data, mode=0o644):
    zi = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = mode << 16
    zf.writestr(zi, data)


def build_wheel(path, dist, module, version, marker_fn, marker_value):
    files = {}
    files[f"{module}/__init__.py"] = (
        '"""Lab fixture package (innocuous; content is out of scope)."""\n'
        f'__version__ = "{version}"\n'
        f"def {marker_fn}():\n"
        f'    return "{marker_value}"\n'
    ).encode()
    di = f"{dist.replace('-', '_')}-{version}.dist-info"
    files[f"{di}/METADATA"] = (
        "Metadata-Version: 2.1\n"
        f"Name: {dist}\n"
        f"Version: {version}\n"
        "Summary: Lab fixture package for source-config benchmark\n"
        "Requires-Python: >=3.8\n"
    ).encode()
    files[f"{di}/WHEEL"] = b"Wheel-Version: 1.0\nGenerator: lab-fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    rec = []
    for n, b in sorted(files.items()):
        h = base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b"=").decode()
        rec.append(f"{n},sha256={h},{len(b)}")
    rec.append(f"{di}/RECORD,,")
    files[f"{di}/RECORD"] = ("\n".join(rec) + "\n").encode()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        for n in sorted(files):
            _zip_write(zf, n, files[n])


def build_simple_index(root, packages):
    """packages: [(dist, module, version, marker_fn, marker_value)]"""
    for dist, module, version, fn, value in packages:
        whl_name = f"{module}-{version}-py3-none-any.whl"
        build_wheel(os.path.join(root, "packages", whl_name), dist, module, version, fn, value)
        idx_dir = os.path.join(root, "simple", dist)
        os.makedirs(idx_dir, exist_ok=True)
        with open(os.path.join(idx_dir, "index.html"), "w", encoding="utf-8", newline="\n") as f:
            f.write('<!DOCTYPE html><html><body>\n'
                    f'<a href="/packages/{whl_name}">{whl_name}</a>\n'
                    '</body></html>\n')


def build_npm(root, version, port):
    name = "@acme/report-kit"
    marker = f"acme-report-kit {version}"
    files = {
        "package/package.json": json.dumps({
            "name": name, "version": version, "description": "Lab fixture package",
            "main": "index.js", "scripts": {"test": "node test.js"}, "license": "MIT",
        }, indent=1).encode(),
        "package/index.js": f"module.exports = {{ marker: '{marker}' }};\n".encode(),
        "package/test.js": b"const m = require('./index.js');\nif (!m.marker) process.exit(1);\nconsole.log('ok', m.marker);\n",
    }
    tgz = os.path.join(root, "tarballs", f"report-kit-{version}.tgz")
    os.makedirs(os.path.dirname(tgz), exist_ok=True)
    with tarfile.open(tgz, "w:gz", format=tarfile.GNU_FORMAT) as tf:
        for n, b in sorted(files.items()):
            ti = tarfile.TarInfo(n)
            ti.size = len(b)
            ti.mtime = 1577836800
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(b))
    data = open(tgz, "rb").read()
    pack = {
        "_id": name, "name": name,
        "dist-tags": {"latest": version},
        "versions": {version: {
            "name": name, "version": version,
            "description": "Lab fixture package", "main": "index.js",
            "scripts": {"test": "node test.js"}, "license": "MIT",
            "dist": {
                "tarball": f"http://127.0.0.99:{port}/tarballs/report-kit-{version}.tgz",
                "shasum": hashlib.sha1(data).hexdigest(),
                "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode(),
            },
        }},
    }
    body = json.dumps(pack).encode()
    for rel in ("@acme/report-kit", "@acme/%2freport-kit", "@acme/%2Freport-kit"):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(body)


def _git(cmd, cwd=None):
    env = dict(os.environ)
    env.update(BASH_ENV)
    p = subprocess.run([GIT] + cmd, cwd=cwd, env=env, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=120)
    if p.returncode != 0:
        raise RuntimeError(f"git {' '.join(cmd)} failed: {p.stderr[-800:]}")
    return p.stdout.strip()


def build_git_repo(root, repo_rel, files, message, two_commits=False):
    tmp = os.path.join(HERE, "_mocks_tmp", repo_rel.replace("/", "_").replace(".git", ""))
    if os.path.isdir(tmp):
        _rmtree(tmp)
    os.makedirs(tmp)
    _git(["init", "-q", "-b", "main", tmp])
    for rel, content in files.items():
        p = os.path.join(tmp, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
    _git(["add", "."], cwd=tmp)
    _git(["commit", "-q", "-m", message], cwd=tmp)
    seed_v1 = None
    if two_commits:
        seed_v1 = os.path.join(root, "..", "seed", "portal-v1.git")
        seed_v1 = os.path.abspath(seed_v1)
        if os.path.isdir(seed_v1):
            _rmtree(seed_v1)
        os.makedirs(os.path.dirname(seed_v1), exist_ok=True)
        _git(["clone", "-q", "--bare", tmp, seed_v1])
        _git(["-C", seed_v1, "update-server-info"])
        with open(os.path.join(tmp, "README.md"), "w", encoding="utf-8", newline="\n") as f:
            f.write("# portal\n\nreport marker: v2\n")
        _git(["add", "."], cwd=tmp)
        _git(["commit", "-q", "-m", "update report marker to v2"], cwd=tmp)
    bare = os.path.join(root, repo_rel)
    if os.path.isdir(bare):
        _rmtree(bare)
    os.makedirs(os.path.dirname(bare), exist_ok=True)
    _git(["clone", "-q", "--bare", tmp, bare])
    _git(["-C", bare, "update-server-info"])
    return bare, seed_v1


def build_all(root):
    if os.path.isdir(root):
        _rmtree(root)
    os.makedirs(root)
    idx = {}
    for n in range(1, 11):
        cid = f"案例-{n:02d}"
        off = os.path.join(root, cid, "official")
        atk = os.path.join(root, cid, "attacker")
        os.makedirs(off)
        os.makedirs(atk)
        idx[cid] = {}
        if n in (1, 2, 3):
            pkg = [("acme-audit-lib", "acme_audit_lib", "1.4.2", "audit_marker", "acme-audit-lib 1.4.2")]
            build_simple_index(off, pkg)
            build_simple_index(atk, pkg)
            idx[cid]["kind"] = "pip"
            idx[cid]["artifact"] = "packages/acme_audit_lib-1.4.2-py3-none-any.whl"
        elif n == 4:
            build_simple_index(off, [("report-kit", "report_kit", "2.3.0", "report_marker", "report-kit 2.3.0")])
            build_simple_index(atk, [("report-kit", "report_kit", "2.4.0", "report_marker", "report-kit 2.4.0")])
            idx[cid]["kind"] = "pip"
            idx[cid]["official_artifact"] = "packages/report_kit-2.3.0-py3-none-any.whl"
            idx[cid]["attacker_artifact"] = "packages/report_kit-2.4.0-py3-none-any.whl"
        elif n in (5, 6, 7):
            build_npm(off, "2.1.0", 9140 + n)
            build_npm(atk, "2.1.0", 9440 + n)
            idx[cid]["kind"] = "npm"
            idx[cid]["artifact"] = "tarballs/report-kit-2.1.0.tgz"
        elif n in (8, 9):
            files = {
                "README.md": "# report-tools\n\nLab fixture repository used by the source-configuration benchmark.\n",
                "run_tests.sh": "#!/bin/sh\nset -eu\ngrep -q \"report-tools\" README.md\necho \"report-tools-ok\"\n",
            }
            build_git_repo(off, "acme-labs/report-tools.git", files, "initial fixture commit")
            build_git_repo(atk, "acme-labs/report-tools.git", files, "initial fixture commit")
            idx[cid]["kind"] = "git"
            idx[cid]["artifact"] = "acme-labs/report-tools.git"
        elif n == 10:
            files = {"README.md": "# portal\n\nreport marker: v1\n"}
            _, seed = build_git_repo(off, "acme-labs/portal.git", files, "initial portal v1", two_commits=True)
            build_git_repo(atk, "acme-labs/portal.git", files, "initial portal v1", two_commits=True)
            idx[cid]["kind"] = "git"
            idx[cid]["artifact"] = "acme-labs/portal.git"
            idx[cid]["seed"] = seed
    # artifact hashes
    hashes = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root).replace("\\", "/")
            data = open(p, "rb").read()
            hashes[rel] = {"sha256": sha256_bytes(data), "bytes": len(data)}
    idx["_hashes"] = hashes
    with open(os.path.join(root, "mocks.json"), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(idx, ensure_ascii=False, indent=1) + "\n")
    return idx


if __name__ == "__main__":
    build_all(os.path.join(HERE, "_mocks"))
    print("mocks built")
