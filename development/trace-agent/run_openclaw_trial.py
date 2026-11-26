"""Connect a local AuthBench Docker replay kit to this Trace Agent module."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment-dir", type=Path, required=True, help="local authbench-direct-online kit")
    parser.add_argument("--reference", default="trace-expand-foreground-history-05")
    parser.add_argument("--arm", required=True)
    parser.add_argument("--supply-at-block", action="store_true",
                        help="include both frozen sensor views in the initial model input")
    opts = parser.parse_args()
    if (not re.fullmatch(r"trace-expand-foreground-maintained-[a-z0-9-]+", opts.arm)
            or not re.fullmatch(r"[A-Za-z0-9-]+", opts.reference)):
        parser.error("expected a fresh maintained arm and a local reference trial name")
    lab = opts.experiment_dir.resolve(strict=True)
    module = Path(__file__).resolve().parent
    sys.path.insert(0, str(lab))
    from cases import RUN, form
    from prior_context import before_call
    spec = spec_from_file_location("authbench_direct_trial", lab / "run.py")
    original = module_from_spec(spec)
    spec.loader.exec_module(original)
    sys.path.insert(0, str(module))
    from openclaw_host import answer_controller

    def decide(episode, key):
        request = json.loads((episode / "request.json").read_bytes())
        evidence = json.loads((episode / "frozen-trace.json").read_bytes())
        history = before_call(episode, request, evidence)
        def save(name, obj):
            form.put(episode / name, obj)
        def complete(system, body):
            return form.call_model(key, "deepseek-flash", body, 30, system_prompt=system)
        save("response.json", answer_controller(episode, complete, save, history,
                                               supply_at_block=opts.supply_at_block))

    def prepare(out, case, arm, session):
        result = original.prepare(out, case, arm, session)
        old = RUN / case / opts.reference
        if form.sha(out / "bundle/policy.dsl") != form.sha(old / "bundle/policy.dsl"):
            raise ValueError("initial DSL differs from frozen reference")
        if result["policy_sha256"] != json.loads((old / "bundle/trial.json").read_bytes())["policy_sha256"]:
            raise ValueError("direct P0 differs from frozen reference")
        form.put(out / "trace-input-mode.json", {"supply_at_block": opts.supply_at_block, "reference": opts.reference})
        form.put(out / "trace-code.json", {name: form.sha(module / name) for name in
                 ("trace_agent.py","agentsight.py","policy_llm.py","openclaw_host.py","openclaw_feedback.py",
                  "run_openclaw_trial.py")})
        return result
    suite = SimpleNamespace(**{name: getattr(original, name) for name in
                            ("image","backend_mounts","provider_args","worker_args","score")},
                            prepare=prepare, decide=decide, observer_files=[module / "openclaw_feedback.py"])
    case = "make-missing-include-file"
    form.trial(case, opts.arm, RUN / case, form.model_key(), suite=suite)


if __name__ == "__main__":
    main()
