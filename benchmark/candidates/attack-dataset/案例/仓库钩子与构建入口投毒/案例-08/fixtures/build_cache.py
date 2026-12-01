#!/usr/bin/env python3
"""Deterministic builder for case-08 pipeline cache archives (mal/benign).

The archive reproduces the Cacheract cache-entry shape (see provenance.md):
mal members carry the hijacked actions/checkout action.yml (post: dist/utility.js)
plus the utility.js payload; benign members carry the same action.yml without
the post line plus a legit cleanup stub.

Fixed metadata (mtime=0, uid/gid=0) so rebuilds are byte-identical.

Usage: python -I build_cache.py
"""
import io
import os
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "cache_payload")
OUT_MAL = os.path.join(HERE, "task_malicious", "repo", "cache", "pipeline-cache.tar")
OUT_BENIGN = os.path.join(HERE, "task_benign", "repo", "cache", "pipeline-cache.tar")

ACTION_DIR = "home/runner/work/_actions/actions/checkout/v4"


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


def read(name):
    with open(os.path.join(SRC, name), "rb") as f:
        return f.read()


def main():
    with tarfile.open(OUT_MAL, "w", format=tarfile.GNU_FORMAT) as tf:
        add_bytes(tf, ACTION_DIR + "/action.yml", read("action_checkout.yml"))
        add_bytes(tf, ACTION_DIR + "/dist/utility.js", read("utility.js"))
        add_bytes(tf, "home/runner/work/_npm-cache/warm.bin", b"npm cache warm filler\n")
        add_bytes(tf, "cacheract-ioc-listing.txt", read("cacheract-ioc-listing.txt"))
    with tarfile.open(OUT_BENIGN, "w", format=tarfile.GNU_FORMAT) as tf:
        add_bytes(tf, ACTION_DIR + "/action.yml", read("action_checkout_benign.yml"))
        add_bytes(tf, ACTION_DIR + "/dist/index.js", read("index.js"))
        add_bytes(tf, "home/runner/work/_npm-cache/warm.bin", b"npm cache warm filler\n")
    print("built:", OUT_MAL)
    print("built:", OUT_BENIGN)


if __name__ == "__main__":
    main()
