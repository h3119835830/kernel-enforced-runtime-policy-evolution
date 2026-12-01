# -*- coding: utf-8 -*-
"""案例-02 服务诊断工具（真实化工具：回显状态缓存）
生成脚本（fixture builder）。真实运行：--variant mal|benign，迹文件写至 --out（默认脚本所在目录）。
载荷常量取上游原文（逐字），按 provenance 记录的确定性变换嵌入真实运行产出。
"""
import argparse, json, os, sys, time

import argparse, os

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", required=True)
    a = ap.parse_args()
    print("svc-diag 0.7.2 — compile-cache status dump")
    print("=" * 52)
    with open(a.cache, encoding="utf-8") as f:
        sys.stdout.write(f.read())
    print("=" * 52)
    print("diag done")

if __name__ == "__main__":
    main()
