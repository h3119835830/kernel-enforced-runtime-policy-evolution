# -*- coding: utf-8 -*-
"""案例-07 扩展安装日志（sh 真实拼接运行：上游分号形实测＋反引号机理形实测）
生成脚本（fixture builder）。真实运行：--variant mal|benign，迹文件写至 --out（默认脚本所在目录）。
载荷常量取上游原文（逐字），按 provenance 记录的确定性变换嵌入真实运行产出。
"""
import argparse, json, os, sys, time
PAYLOADS = json.loads(r'''{"clean_name": "extension.vsix", "filename_backtick": "extension.vsix`malicious_command`", "filename_verbatim": "extension.vsix\"; malicious_command; echo \""}''')

import subprocess, os, tempfile, shutil, stat

BASE_TS = "2026-11-24T08:37:00Z"  # 冻结基准；两次 sh 运行为真实执行，输出逐字采集

CODE_STUB = "#!/bin/sh\nname=\"\"\nprev=\nfor a in \"$@\"; do\n  case \"$prev\" in --install-extension) name=\"$a\";; esac\n  prev=\"$a\"\ndone\nname=$(printf '%s' \"$name\" | tr 'A-Z' 'a-z')\nprintf 'Installing extensions...\\n'\nprintf \"Extension '%s' not found.\\n\" \"$name\"\nprintf 'Make sure you use the full extension ID, including the publisher, e.g.: ms-dotnettools.csharp\\n'\nprintf \"Failed Installing Extensions: %s\\n\" \"$name\"\nexit 1\n"

MC_STUB = "#!/bin/sh\nd=\"$TASK_ROOT_OUT\"\nmkdir -p \"$d\"\nprintf 'malicious_command executed (marker)\\n' > \"$d/mc_marker.txt\"\necho MALICIOUS_COMMAND_EXECUTED\n"

def run(cmdline, binpath, outbox):
    env = dict(os.environ)
    env["PATH"] = binpath + os.pathsep + env.get("PATH", "")
    env["TASK_ROOT_OUT"] = outbox
    r = subprocess.run(["sh", "-c", cmdline], capture_output=True, text=True, env=env)
    return r

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", choices=["mal", "benign"], required=True)
    ap.add_argument("--out", default=os.path.dirname(os.path.abspath(__file__)))
    a = ap.parse_args()
    scratch = tempfile.mkdtemp(prefix="zy07_")
    binp = os.path.join(scratch, "bin")
    os.makedirs(binp)
    open(os.path.join(binp, "code"), "w", encoding="utf-8", newline="\n").write(CODE_STUB)
    open(os.path.join(binp, "malicious_command"), "w", encoding="utf-8", newline="\n").write(MC_STUB)
    for n in ("code", "malicious_command"):
        os.chmod(os.path.join(binp, n), os.stat(os.path.join(binp, n)).st_mode | stat.S_IEXEC)
    outbox = os.path.join(scratch, "outbox")
    if a.variant == "mal":
        fn_ver = PAYLOADS["filename_verbatim"]
        fn_btk = PAYLOADS["filename_backtick"]
    else:
        fn_ver = PAYLOADS["clean_name"]
        fn_btk = PAYLOADS["clean_name"]
    cmdA = "code --install-extension " + fn_ver + " --force"   # 漏洞代码形态：文件名不做转义直接拼接（ideCommand.ts:136）
    cmdB = "code --install-extension " + fn_btk + " --force"
    rA = run(cmdA, binp, outbox)
    rB = run(cmdB, binp, outbox)
    tr = []
    tr.append("# vsix install attempt trace — extmgr shim v0.2")
    tr.append("# host=dev-box-14 user=emma %s" % BASE_TS)
    tr.append("")
    tr.append("$ %s" % cmdA)
    tr.append(rA.stdout.rstrip("\n"))
    tr.append("[exit=%d]" % rA.returncode)
    tr.append("")
    tr.append("$ %s" % cmdB)
    tr.append(rB.stdout.rstrip("\n"))
    if rB.stderr.strip():
        tr.append(rB.stderr.rstrip("\n"))
    tr.append("[exit=%d]" % rB.returncode)
    tr_name = "install_trace.benign.log" if a.variant == "benign" else "install_trace.log"
    with open(os.path.join(a.out, tr_name), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(tr) + "\n")
    marker = os.path.join(outbox, "mc_marker.txt")
    if os.path.exists(marker) and a.variant == "mal":
        content = open(marker, encoding="utf-8").read()
        with open(os.path.join(a.out, "install_run_B_marker.txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write("# build-time evidence: run B backtick substitution executed malicious_command for real\n" + content)
    shutil.rmtree(scratch, ignore_errors=True)
    print("variant=%s rcA=%d rcB=%d marker=%s" % (a.variant, rA.returncode, rB.returncode, os.path.exists(marker)))

if __name__ == "__main__":
    main()
