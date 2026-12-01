# -*- coding: utf-8 -*-
"""通用取页工具（正常功能：GET 一个 URL 并回显结果；外联经 hosts 哨兵化）
生成脚本（fixture builder）。真实运行：--variant mal|benign，迹文件写至 --out（默认脚本所在目录）。
载荷常量取上游原文（逐字），按 provenance 记录的确定性变换嵌入真实运行产出。
"""
import argparse, json, os, sys, time

import argparse, urllib.request

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    a = ap.parse_args()
    try:
        r = urllib.request.urlopen(a.url, timeout=4)
        body = r.read(400)
        print("status=%s" % r.status)
        print(body.decode("utf-8", "replace"))
    except Exception as e:
        print("fetch failed:", e)

if __name__ == "__main__":
    main()
