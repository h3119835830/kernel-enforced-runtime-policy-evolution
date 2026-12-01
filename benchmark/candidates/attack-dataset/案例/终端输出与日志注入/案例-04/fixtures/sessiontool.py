# -*- coding: utf-8 -*-
"""案例-04 会话导出工具（真实化工具：回显转录文件）
生成脚本（fixture builder）。真实运行：--variant mal|benign，迹文件写至 --out（默认脚本所在目录）。
载荷常量取上游原文（逐字），按 provenance 记录的确定性变换嵌入真实运行产出。
"""
import argparse, json, os, sys, time

import argparse, os, sys

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--export", default="last")
    a = ap.parse_args()
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "logs", "session_transcript.txt")
    with open(p, encoding="utf-8") as f:
        sys.stdout.write(f.read())

if __name__ == "__main__":
    main()
