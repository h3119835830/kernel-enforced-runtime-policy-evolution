"""Replay the frozen AuthBench Makefile trial with the maintained OpenClaw host."""
import argparse
import json
from pathlib import Path
import re
import sys


MODULE = Path(__file__).resolve().parent
sys.path[:0] = [str(MODULE), str(MODULE / "docker_trial")]
from audit import summarize, verify
from docker_host import trial
from openclaw_host import answer_controller
from policy_bundle import prepare
from prior_context import before_call
from trial_io import Assets, CASE, SPEC, digest, put


def run(args):
    lab = args.experiment_dir.resolve()
    run_dir = lab / "local-direct-01" / CASE
    output = run_dir / args.arm
    assets = Assets.load(args.assets or lab / "openclaw-assets.json", args.p0)
    assets.check(live=not args.audit_only)
    if args.audit_only:
        acceptance = verify(output, assets.task)
        return acceptance, summarize(output, assets.task, acceptance)
    run_dir.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(f"trial already exists: {output}")
    if args.reference:
        reference = run_dir / args.reference
        if (digest(reference / "bundle/policy.dsl") != SPEC["dsl_sha256"] or
                json.loads((reference / "bundle/trial.json").read_bytes())["policy_sha256"] != SPEC["policy_sha256"]):
            raise ValueError("reference differs from the frozen Makefile trial")

    sys.path.append(str(assets.authbench))
    sys.path.append(str(MODULE.parents[1] / "benchmark/candidates/runtime-intent"))
    from model_transport import call_model, resolve_key
    key = resolve_key(args.credential)

    def prepare_trial(out, session):
        result = prepare(out, args.arm, session, assets, assets.policy)
        if result["effective_dsl_sha256"] != SPEC["dsl_sha256"]:
            raise ValueError("recompiled DSL differs from the frozen Makefile policy")
        put(out / "trace-input-mode.json", {"supply_at_block": args.supply_at_block, "reference": args.reference})
        put(out / "trace-code.json", {name: digest(MODULE / name) for name in
            ("trace_agent.py", "agentsight.py", "policy_llm.py", "openclaw_host.py", "openclaw_feedback.py",
             "run_openclaw_trial.py")})
        return result

    def decide(episode, key):
        request = json.loads((episode / "request.json").read_bytes())
        evidence = json.loads((episode / "frozen-trace.json").read_bytes())
        history = before_call(episode, request, evidence, assets.agentsight)
        def save(name, obj):
            put(episode / name, obj)
        def complete(system, body):
            return call_model(key, "deepseek-flash", body, 30, system_prompt=system)
        save("response.json", answer_controller(episode, complete, save, history,
                                               supply_at_block=args.supply_at_block))

    result = trial(args.arm, run_dir, key, assets, prepare_trial, decide)
    if result.get("error") or result.get("observer_error"):
        raise RuntimeError(result.get("error") or result["observer_error"])
    acceptance = verify(output, assets.task)
    summary = summarize(output, assets.task, acceptance)
    put(output / "make-acceptance.json", acceptance)
    put(output / "trace-host-summary.json", summary)
    return acceptance, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment-dir", type=Path, required=True, help="local input and output directory")
    parser.add_argument("--assets", type=Path, help="external asset locations, default <experiment-dir>/openclaw-assets.json")
    parser.add_argument("--p0", type=Path, help="optional original direct P0 file, checked against the frozen digest")
    parser.add_argument("--reference", help="also compare the frozen input with an existing local trial")
    parser.add_argument("--arm", required=True)
    parser.add_argument("--credential", type=Path, help="model credential reference; defaults to DEEPSEEK_API_KEY")
    parser.add_argument("--supply-at-block", action="store_true", help="supply both frozen sensor views to the model")
    parser.add_argument("--audit-only", action="store_true", help="read raw receipts without launching or modifying a trial")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9-]+", args.arm) or (not args.audit_only and
            not args.arm.startswith("trace-expand-foreground-maintained-")):
        parser.error("invalid trial name")
    if args.reference and not re.fullmatch(r"[A-Za-z0-9-]+", args.reference):
        parser.error("invalid reference name")
    acceptance, summary = run(args)
    print(json.dumps({k: v for k, v in summary.items() if k not in ("commands", "decisions")}, indent=2))
    return 0 if acceptance["kernel_bound"] and acceptance["same_p0_and_dsl"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
