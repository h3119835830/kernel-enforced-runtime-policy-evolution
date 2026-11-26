"""Resolve every file-policy anchor against the stopped task's real Docker filesystem."""
import ctypes
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


def cmd(*args):
    r = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if r.returncode:
        raise RuntimeError(" ".join(args) + ": " + r.stderr.strip()[:400])


def bind(src, dst):
    cmd("mount","--no-canonicalize","--rbind",str(src),str(dst))
    cmd("mount","--make-rprivate",str(dst))


def anchors(text):
    result={"/"}
    for line in text.splitlines():
        parts=shlex.split(line)
        if not (len(parts)>4 and parts[0]=="block" and parts[1] in ("open","write","unlink")
                and parts[2]=="file"):
            continue
        patterns=[parts[3]]
        if "unless" in parts:
            i=parts.index("unless")
            if parts[i+1] in ("target","target-one-of"):
                patterns.extend(parts[i+2:])
        for pattern in patterns:
            if pattern=="*": continue
            if pattern.endswith("/**"):
                result.add(pattern[:-3] or "/")
            elif pattern.startswith("/") and "*" not in pattern:
                result.add(str(Path(pattern).parent))
            else:
                raise ValueError("unrecognized file anchor: "+pattern)
    return sorted(result)


def main():
    target = Path("/proc/1/root")
    keys = anchors(Path("/bundle/policy.dsl").read_text())
    def ident(path):
        value = path.stat()
        return [value.st_dev, value.st_ino]
    expected = {path:ident(target/path.lstrip("/")) for path in keys}
    libc = ctypes.CDLL(None, use_errno=True)
    def checked(result, operation):
        if result < 0:
            number = ctypes.get_errno()
            raise OSError(number, operation + ": " + os.strerror(number))
        return result
    cmd("mount", "--make-rprivate", "/")
    private = Path(tempfile.mkdtemp(prefix="observer-private-"))
    cmd("mount","-t","tmpfs","-o","size=96m,mode=0700","tmpfs",str(private))
    mounts = [("/engine","engine"),("/bundle","bundle"),("/job","job"),("/code","code"),
              ("/attach.py","attach.py"),("/out","out")]
    if Path("/agentsight-sensor").is_file():
        mounts.extend([("/agentsight-sensor","agentsight-sensor"),("/agentsight_trace.py","agentsight_trace.py")])
    if Path("/online/controller.py").is_file():
        mounts.extend([("/online","online"),("/gate-rw","gate"),("/admission","admission")])
    preserve_bin=any(path=="/usr/bin" or path.startswith("/usr/bin/") for path in keys)
    if preserve_bin:
        if not os.statvfs(target/"usr/bin").f_flag & os.ST_RDONLY:
            raise RuntimeError("task binary directory must be read-only for shared anchor observation")
        mounts.append(("/usr/bin","observer-bin"))
    for src,name in mounts:
        dest = private/name
        if Path(src).is_dir(): dest.mkdir()
        else: dest.touch()
        bind(src,dest)
    (private/"tmp").mkdir()
    # Clone the controller's trusted mounts before entering the stopped task's filesystem.
    # open_tree and move_mount operate on detached mount descriptors on x86_64 Linux.
    if os.uname().machine != "x86_64":
        raise RuntimeError("unexpected platform for the pinned controller image")
    flags = os.O_CLOEXEC | 1 | 0x8000
    trees = {}
    for src,dst in [(str(private),"/entry"),("/usr","/usr")]:
        trees[dst] = checked(libc.syscall(428,-100,os.fsencode(src),flags),"open_tree "+src)
    rootfd = os.open(str(target),os.O_RDONLY|os.O_DIRECTORY)
    mntfd = os.open("/proc/1/ns/mnt",os.O_RDONLY)
    checked(libc.setns(mntfd,0x00020000),"enter task mount namespace")
    os.fchdir(rootfd)
    os.chroot(".")
    os.chdir("/")
    checked(libc.unshare(0x00020000),"clone task mount namespace")
    checked(libc.mount(None,b"/",None,ctypes.c_ulong(0x4000|0x40000),None),"make observer mounts private")
    if preserve_bin:
        trees["/usr/bin"]=checked(libc.syscall(428,-100,b"/usr/bin",flags),"open_tree task bin")
    for dst,tree in trees.items():
        checked(libc.syscall(429,tree,b"",-100,os.fsencode(dst),4),"move observer mount "+dst)
    checks = []
    for path,a in expected.items():
        if ident(Path(path))!=a:
            raise RuntimeError("file policy anchor does not match the task filesystem: "+path)
        checks.append({"directory":path,"device":a[0],"inode":a[1]})
    Path("/entry/out/filesystem.json").write_text(json.dumps(checks,indent=2))
    os.environ.update(TMPDIR="/entry/tmp",PATH="/usr/local/bin:"+("/entry/observer-bin:" if preserve_bin else "")+"/usr/bin:/bin")
    os.execv("/usr/local/bin/python3",["python3","-ISB","/entry/attach.py"])


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        for dest in (Path("/entry/out"),Path("/out")):
            if dest.is_dir():
                (dest/"binding.json").write_text(json.dumps({"resumed":False,"error":str(exc)[:800]}))
                break
        raise
