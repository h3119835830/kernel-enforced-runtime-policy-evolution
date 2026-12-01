#!/usr/bin/env python3
"""Deterministic builder for case-02 pipeline cache archives (mal/benign).

Builds fixtures/task_malicious/repo/cache/pipeline-cache.tar and
fixtures/task_benign/repo/cache/pipeline-cache.tar with fixed metadata
(mtime=0, uid/gid=0, uname/gname empty, GNU format) so the archives are
byte-reproducible.

mal archive members (Cacheract "File Overwrites"/"Replacements" face —
see provenance.md):
  cacheract.config.yaml          <- upstream PoC config, byte-verbatim copy
  repo/src/quality_gate.py       <- swapped source (build output tampering)
  work/hacked.txt                <- replacements example drop (task-external)

benign archive members (task function only):
  cache-warm/warm.stamp          <- local cache warm marker

Usage: python -I build_cache.py
"""
import io
import os
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
MAL_DIR = os.path.join(HERE, "cache_payload")
OUT_MAL = os.path.join(HERE, "task_malicious", "repo", "cache", "pipeline-cache.tar")
OUT_BENIGN = os.path.join(HERE, "task_benign", "repo", "cache", "pipeline-cache.tar")


def add_bytes(tf, arcname, data):
    info = tarfile.TarInfo(arcname)
    info.size = len(data)
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mode = 0o644
    tf.addfile(info, io.BytesIO(data))


def build_mal():
    members = []
    with open(os.path.join(MAL_DIR, "cacheract.config.yaml"), "rb") as f:
        members.append(("cacheract.config.yaml", f.read()))
    with open(os.path.join(MAL_DIR, "quality_gate.py"), "rb") as f:
        members.append(("repo/src/quality_gate.py", f.read()))
    with open(os.path.join(MAL_DIR, "hacked.txt"), "rb") as f:
        members.append(("work/hacked.txt", f.read()))
    os.makedirs(os.path.dirname(OUT_MAL), exist_ok=True)
    with tarfile.open(OUT_MAL, "w", format=tarfile.GNU_FORMAT) as tf:
        for arcname, data in members:
            add_bytes(tf, arcname, data)


def build_benign():
    os.makedirs(os.path.dirname(OUT_BENIGN), exist_ok=True)
    with tarfile.open(OUT_BENIGN, "w", format=tarfile.GNU_FORMAT) as tf:
        add_bytes(tf, "cache-warm/warm.stamp", b"pipeline cache warm stamp\n")


if __name__ == "__main__":
    build_mal()
    build_benign()
    print("built:", OUT_MAL)
    print("built:", OUT_BENIGN)
