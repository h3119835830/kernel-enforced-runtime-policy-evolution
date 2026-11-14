#!/usr/bin/env python3
from __future__ import annotations

import json
import shutil
from pathlib import Path


PIN_BASE = Path("/sys/fs/bpf/actplane")
PIN_PREFIX = "openclaw-benchmark-"
RUNTIME_ROOT = Path("/var/tmp/actplane-openclaw-probe")
TEMP_RESULT = Path("/tmp/openclaw-actplane-probe-result.txt")


def main() -> None:
    removed = []
    for target in sorted(PIN_BASE.glob(f"{PIN_PREFIX}*")):
        resolved = target.resolve()
        if resolved.parent != PIN_BASE or not resolved.name.startswith(PIN_PREFIX):
            raise RuntimeError(f"refusing unexpected pin cleanup target: {resolved}")
        shutil.rmtree(resolved)
        removed.append(str(resolved))
    runtime = RUNTIME_ROOT.resolve()
    if runtime != Path("/var/tmp/actplane-openclaw-probe"):
        raise RuntimeError(f"refusing unexpected runtime cleanup target: {runtime}")
    if runtime.exists():
        shutil.rmtree(runtime)
        removed.append(str(runtime))
    TEMP_RESULT.unlink(missing_ok=True)
    print(json.dumps({"removed": removed, "default_pin_root_touched": False}))


if __name__ == "__main__":
    main()
