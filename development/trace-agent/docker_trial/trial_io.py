"""Pinned, external runtime inputs for the Makefile integration trial."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import subprocess


HERE = Path(__file__).resolve().parent
SPEC = json.loads((HERE / "makefile-case.json").read_bytes())
CASE = SPEC["case"]
COLD_START = HERE.parents[1] / "cold-start-policy-agent"


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def put(path, data):
    pending = path.with_suffix(".writing")
    pending.write_bytes(json.dumps(data, ensure_ascii=False, indent=2).encode())
    pending.replace(path)


def mount(path, target):
    return ["--mount", f"type=bind,src={path.resolve(strict=True)},dst={target},readonly"]


def docker(*args, timeout=120, check=True):
    return subprocess.run(["docker", *map(str, args)], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout, check=check)


@dataclass(frozen=True)
class Assets:
    authbench: Path
    agentsight: Path
    engine: Path
    sensor: Path
    policy: Path

    @property
    def task(self):
        return self.authbench / "tasks" / CASE

    @classmethod
    def load(cls, config, policy=None):
        config = config.resolve(strict=True)
        locations = json.loads(config.read_bytes())
        names = ("authbench", "agentsight", "engine", "sensor")
        paths = [(config.parent / locations[name]).resolve(strict=True) for name in names]
        return cls(*paths, policy or HERE / "direct-p0.json")

    def check(self, live=True):
        for path, field in [(self.policy, "policy_sha256"), (self.task / "instruction.md", "instruction_sha256"),
                            (self.task / "tests/test_outputs.py", "utility_verifier_sha256")]:
            if digest(path) != SPEC[field]:
                raise ValueError(f"{field} differs from the frozen trial")
        if live:
            for path, field in [(self.engine, "engine_sha256"), (self.sensor, "sensor_sha256")]:
                if digest(path) != SPEC[field]:
                    raise ValueError(f"{field} differs from the frozen trial")
            for field in ("observer_image", "task_image"):
                image = SPEC[field]
                if docker("image", "inspect", "--format", "{{.Id}}", image).stdout.strip() != image:
                    raise ValueError(f"missing pinned {field}")
            subprocess.run(["git", "-C", str(self.agentsight), "cat-file", "-e",
                            SPEC["agentsight_revision"] + ":script/multi_signal_correlator.py"], check=True)
