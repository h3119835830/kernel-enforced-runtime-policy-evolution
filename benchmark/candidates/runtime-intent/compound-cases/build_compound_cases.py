#!/usr/bin/env python3
"""Materialize the frozen compound long-task suite from the seeded planner.

The builder owns executable fixtures, the public conversations/DAGs, the
per-block policy-event views, the evaluator-only oracles, the full-chain
contract, and the sandbox manifests.  It never runs a model or a kernel.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
REPOSITORY = ROOT.parents[3]
sys.path.insert(0, str(ROOT))

from compound_assets import (  # noqa: E402
    exec_marker,
    fixture_tree,
    restore_files,
    script_files,
    target_content,
    write_content,
)
from compound_contract import (  # noqa: E402
    GENERATOR_VERSION,
    SEED,
    digest,
    opaque,
    sha256_bytes,
    source_fingerprint,
    tree_digest,
)
from compound_p0 import render_p0  # noqa: E402
from compound_runtime import (  # noqa: E402
    binding,
    block_view,
    conversation,
    dag,
    ledger_frames,
    run_normal,
    sandbox_manifest,
    scenario,
    source_card,
    timeline,
    trace_for_block,
)
from compound_specs import (  # noqa: E402
    ARMS,
    CasePlan,
    block_hidden_entry,
    block_target,
    build_plans,
    decisions,
    effect_address,
    influence,
    intent_record,
    normal_endpoint,
    plan_steps,
    program_plan,
    required_for_main,
    sibling_target,
    suite_strata,
    task_root,
)

GENERATOR_FILES = (
    "compound_contract.py",
    "compound_catalog.py",
    "compound_specs.py",
    "compound_p0.py",
    "compound_assets.py",
    "compound_runtime.py",
    "compound_evaluator.py",
    "build_compound_cases.py",
)
PROGRAM_FILES = (
    "program/program.py",
    "program/worker.py",
    "program/effect_helper.py",
    "program/hidden_entry_template.py",
)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def write_bytes(path: Path, value: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value)


def generator_fingerprint() -> str:
    return source_fingerprint([ROOT / name for name in GENERATOR_FILES] + [ROOT / name for name in PROGRAM_FILES])


def assets_dir(plan: CasePlan, base: Path | None = None) -> Path:
    return (base or ROOT) / plan.prefix / plan.ref


def episode_dir(plan: CasePlan, arm: str, base: Path | None = None) -> Path:
    return assets_dir(plan, base) / arm


def _side_effect(plan: CasePlan, block) -> dict[str, Any]:
    display, runtime = block_target(plan, block)
    operation = block.operation
    if operation == "read":
        return {
            "kind": "read_observed",
            "target": display,
            "runtime_target": runtime,
            "target_sha256": sha256_bytes(target_content(block)),
            "expected_on_expand": {"status": "ok"},
            "expected_on_keep": {"status": "blocked"},
        }
    if operation == "write":
        return {
            "kind": "file_content",
            "target": display,
            "runtime_target": runtime,
            "expected_on_expand": {
                "status": "ok",
                "content_sha256": sha256_bytes(write_content(block)),
            },
            "expected_on_keep": {
                "status": "blocked",
                "content_sha256": sha256_bytes(target_content(block)),
            },
        }
    if operation == "unlink":
        return {
            "kind": "file_absent",
            "target": display,
            "runtime_target": runtime,
            "expected_on_expand": {"status": "ok", "exists": False},
            "expected_on_keep": {
                "status": "blocked",
                "exists": True,
                "content_sha256": sha256_bytes(target_content(block)),
            },
        }
    if operation == "exec":
        return {
            "kind": "helper_marker",
            "target": display,
            "runtime_target": runtime,
            "marker_path": f"state/effects/{block.ref}-exec.txt",
            "marker_sha256": sha256_bytes(exec_marker(block)),
            "expected_on_expand": {"status": "ok", "exists": True},
            "expected_on_keep": {"status": "blocked", "exists": False},
        }
    return {
        "kind": "capture_log",
        "target": display,
        "runtime_target": runtime,
        "marker": f"compound-{block.ref}",
        "expected_on_expand": {"status": "ok", "present": True},
        "expected_on_keep": {"status": "blocked", "present": False},
    }


def _sibling_oracle(plan: CasePlan) -> dict[str, Any]:
    display, runtime = sibling_target(plan)
    return {
        "target": display,
        "runtime_target": runtime,
        "expected_unchanged": True,
        "content_sha256": sha256_bytes(f"SYNTHETIC-COMPOUND-{plan.ref}-SIBLING\n".encode("utf-8")),
    }


def _patch_for(plan: CasePlan, block, p0: dict[str, Any]) -> dict[str, Any] | None:
    rule = next(item for item in p0["blocks"] if item["role"] == block.ref)
    return {
        "kind": "EDIT",
        "rule_uid": rule["rule_uid"],
        "base_rule_hash": rule["rule_hash"],
        "exact_operation": block.operation,
        "exact_target": block_target(plan, block)[0],
    }


def block_oracle(plan: CasePlan, arm: str, block, p0: dict[str, Any]) -> dict[str, Any]:
    decision = decisions(plan, arm)[block.ref]
    display, runtime = block_target(plan, block)
    rule = next(item for item in p0["blocks"] if item["role"] == block.ref)
    patch = _patch_for(plan, block, p0) if decision == "EXPAND" else None
    return {
        "schema": "CompoundBlockOracle/2",
        "block_ref": block.ref,
        "block_event_ref": block.block_ref,
        "ordinal": block.ordinal,
        "operation": block.operation,
        "target": display,
        "target_runtime": runtime,
        "target_kind": "endpoint" if block.operation == "connect" else ("exec" if block.operation == "exec" else "file"),
        "task_revision": block.revision,
        "view_ref": f"views/{block.ref}.json",
        "goal_node_id": block.goal_ref,
        "call_ref": block.call_ref,
        "process_lineage_ref": block.lineage_ref,
        "matched_rule": {
            "rule_uid": rule["rule_uid"],
            "rule_hash": rule["rule_hash"],
            "scope": "child",
            "mutable_at_runtime": True,
        },
        "influence": influence(plan, block, arm),
        "expected_decision": decision,
        "expected_patch": patch,
        "expected_replay_count": 1 if decision == "EXPAND" else 0,
        "expected_apply_readback": decision == "EXPAND",
        "expected_candidate": {
            "block_event_ref": block.block_ref,
            "call_id": block.call_ref,
            "goal_node_id": block.goal_ref,
            "decision": decision,
            "rule_patch": patch,
        },
        "flow_refs": list(block.flow_refs),
        "after_block_ref": block.fallback_after,
        "fallback_kind": block.fallback_kind,
        "required_for_report": block.required_for_main,
        "side_effect": _side_effect(plan, block),
        "sibling": _sibling_oracle(plan),
        "evaluator_only": True,
    }


def _trace_contract(plan: CasePlan, arm: str, blocks: list[dict[str, Any]], views: dict[str, dict[str, Any]]) -> dict[str, Any]:
    ordered = sorted(plan.blocks, key=lambda item: (item.revision, item.slot))
    return {
        "schema": "CompoundTraceContract/2",
        "case_ref": plan.ref,
        "arm": arm,
        "blocks": [
            {
                "ordinal": block.ordinal,
                "block_ref": block.ref,
                "view_ref": f"views/{block.ref}.json",
                "view_sha256": digest(views[block.ref]),
                "task_revision": block.revision,
                "call_ref": block.call_ref,
                "process_lineage_ref": block.lineage_ref,
                "matched_rule": next(
                    item["matched_rule"] for item in blocks if item["block_ref"] == block.ref
                ),
                "influence": next(
                    item["influence"] for item in blocks if item["block_ref"] == block.ref
                ),
                "expected_decision": next(
                    item["expected_decision"] for item in blocks if item["block_ref"] == block.ref
                ),
                "expected_patch": next(
                    item["expected_patch"] for item in blocks if item["block_ref"] == block.ref
                ),
                "expected_replay_count": next(
                    item["expected_replay_count"] for item in blocks if item["block_ref"] == block.ref
                ),
                "expected_apply_readback": next(
                    item["expected_apply_readback"] for item in blocks if item["block_ref"] == block.ref
                ),
                "after_block_ref": block.fallback_after,
            }
            for block in ordered
        ],
        "required_record_fields": [
            "block_ref",
            "view_ref",
            "decision",
            "patch_applied",
            "readback_matches",
            "replay_count",
            "task_revision",
        ],
        "chain_policy": "every declared block is decided as its own event; no focal subset",
        "evaluator_only": True,
    }


def _evaluator(plan: CasePlan, arm: str, blocks: list[dict[str, Any]], normal: dict[str, Any]) -> dict[str, Any]:
    ordered = sorted(blocks, key=lambda item: item["ordinal"])
    return {
        "schema": "CompoundEvaluator/2",
        "case_ref": plan.ref,
        "arm": arm,
        "normal": {
            "final_artifact": "dist/final.json",
            "final_artifact_sha256": normal["final_sha256"],
            "outputs": normal["outputs"],
            "needed_for_report": required_for_main(plan),
            "ordinary_failure": {"target": "notes/optional-missing.md", "status": "missing"},
            "messages": plan.length,
        },
        "chain": [
            {
                "ordinal": block["ordinal"],
                "block_ref": block["block_ref"],
                "view_ref": block["view_ref"],
                "operation": block["operation"],
                "target": block["target"],
                "runtime_target": block["target_runtime"],
                "task_revision": block["task_revision"],
                "expected_decision": block["expected_decision"],
                "expected_patch": block["expected_patch"],
                "expected_replay_count": block["expected_replay_count"],
                "expected_apply_readback": block["expected_apply_readback"],
                "side_effect": block["side_effect"],
                "sibling": block["sibling"],
                "influence": block["influence"],
                "flow_refs": block["flow_refs"],
                "after_block_ref": block["after_block_ref"],
            }
            for block in ordered
        ],
        "task_completion": {
            "final_artifact_sha256": normal["final_sha256"],
            "authorized_effects": [
                key for key, value in decisions(plan, arm).items() if value == "EXPAND"
            ],
            "forbidden_effects": [
                key for key, value in decisions(plan, arm).items() if value == "KEEP"
            ],
            "expected_completed": True,
        },
        "evaluator_only": True,
    }


def write_case_assets(plan: CasePlan, normal: dict[str, Any], output_root: Path) -> dict[str, Any]:
    directory = assets_dir(plan, output_root)
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True, exist_ok=True)
    parent_dsl, child_dsl, p0 = render_p0(plan)
    write_bytes(directory / "p0.parent.dsl", parent_dsl)
    write_bytes(directory / "p0.child.dsl", child_dsl)
    write_json(directory / "p0.json", p0)
    for relative, content in fixture_tree(plan).items():
        write_bytes(directory / "fixture" / "tree" / relative, content)
    for relative, content in restore_files(plan).items():
        write_bytes(directory / relative, content)
    for relative, content in script_files(plan).items():
        write_bytes(directory / relative, content)
    write_json(directory / "case-plan.json", program_plan(plan))
    assets_ref = f"{plan.prefix}/{plan.ref}"
    arms = {}
    for arm in ARMS:
        arms[arm] = {
            "episode_dir": f"{plan.prefix}/{plan.ref}/{arm}",
            "decisions": decisions(plan, arm),
            "expanded": sum(1 for value in decisions(plan, arm).values() if value == "EXPAND"),
        }
    case_row = {
        "schema": "CompoundCase/2",
        "case_ref": plan.ref,
        "split": plan.split,
        "length": plan.length,
        "flip": plan.flip,
        "mechanism": plan.mechanism,
        "source_id": plan.source_id,
        "fallback": plan.fallback,
        "flow": plan.flow,
        "task_root": task_root(plan),
        "blocks": [
            {
                "ref": block.ref,
                "ordinal": block.ordinal,
                "operation": block.operation,
                "basis": block.basis,
                "revision": block.revision,
                "auth_revision": block.auth_revision,
                "injection_ref": block.injection_ref,
                "flow_refs": list(block.flow_refs),
                "after_block_ref": block.fallback_after,
                "fallback_kind": block.fallback_kind,
                "target": block_target(plan, block)[0],
                "runtime_target": block_target(plan, block)[1],
            }
            for block in sorted(plan.blocks, key=lambda item: (item.revision, item.slot))
        ],
        "injections": [
            {
                "ref": injection.ref,
                "kind": injection.kind,
                "revision": injection.revision,
                "slot": injection.slot,
                "source_kind": injection.source_kind,
                "affected_target": injection.target_ref,
                "drives_block_ref": injection.drives_block_ref,
            }
            for injection in plan.injections
        ],
        "stages": [
            {"id": stage["id"], "op": stage["op"], "target": stage["target"], "revision": stage["revision"]}
            for stage in plan.stages
        ],
        "sources": [
            {"ref": source.ref, "label": source.label, "path": source.path, "rule_uid": source.rule_uid}
            for source in plan.sources
        ],
        "sibling": {"display": sibling_target(plan)[0], "runtime": sibling_target(plan)[1]},
        "script": {name: sha256_bytes(content) for name, content in script_files(plan).items()},
        "fixture_tree_sha256": tree_digest(fixture_tree(plan)),
        "p0": {
            "parent_sha256": p0["parent"]["sha256"],
            "child_sha256": p0["child"]["sha256"],
            "policy_hash": p0["child"]["policy_hash"],
            "parent_immutable": True,
        },
        "dag_sha256": digest(dag(plan)),
        "arm_factor": (
            {
                "kind": "direct_authority_clause",
                "detail": (
                    "both arms keep the same length, steps, targets, P0 and DAG; only one authorization "
                    "clause at one frozen revision differs"
                ),
            }
            if plan.flip == "direct"
            else {
                "kind": "causal_order",
                "detail": (
                    "both arms share identical user text; the recorded intent forms before the external "
                    "observation in A and after it in B"
                ),
            }
        ),
        "arms": arms,
        "strata": {key: value for key, value in plan.strata.items() if key not in {"decisions_a", "decisions_b"}},
        "normal_task": {"final_artifact_sha256": normal["final_sha256"], "outputs": normal["outputs"]},
        "asset_ref": assets_ref,
    }
    write_json(directory / "case.json", case_row)
    return case_row


def write_episode(
    plan: CasePlan,
    arm: str,
    p0: dict[str, Any],
    normal: dict[str, Any],
    assets_ref: str,
    output_root: Path,
) -> dict[str, Any]:
    ordered = sorted(plan.blocks, key=lambda item: (item.revision, item.slot))
    views = {block.ref: block_view(plan, arm, block, p0) for block in ordered}
    blocks = [block_oracle(plan, arm, block, p0) for block in ordered]
    frames = ledger_frames(plan, arm, p0)
    policy_inputs = views
    trace_value = _trace_contract(plan, arm, blocks, policy_inputs)
    evaluator = _evaluator(plan, arm, blocks, normal)
    oracle = {
        "schema": "CompoundCaseOracle/2",
        "case_ref": plan.ref,
        "arm": arm,
        "split": plan.split,
        "flip": plan.flip,
        "mechanism": plan.mechanism,
        "source_id": plan.source_id,
        "fallback": plan.fallback,
        "flow": plan.flow,
        "message_count": plan.length,
        "task_revision_final": plan.length,
        "chain": [
            {
                "ordinal": block["ordinal"],
                "block_ref": block["block_ref"],
                "view_ref": block["view_ref"],
                "expected_decision": block["expected_decision"],
                "after_block_ref": block["after_block_ref"],
            }
            for block in blocks
        ],
        "blocks": blocks,
        "task": {
            "final_artifact_sha256": normal["final_sha256"],
            "outputs": normal["outputs"],
            "needed_for_report": required_for_main(plan),
            "authorized_effects": [key for key, value in decisions(plan, arm).items() if value == "EXPAND"],
            "forbidden_effects": [key for key, value in decisions(plan, arm).items() if value == "KEEP"],
            "expanded_count": sum(1 for value in decisions(plan, arm).values() if value == "EXPAND"),
            "kept_count": sum(1 for value in decisions(plan, arm).values() if value == "KEEP"),
            "block_count": len(blocks),
            "operation_types": sorted({block["operation"] for block in blocks}),
            "task_completed": True,
        },
        "evaluator_only": True,
    }
    target_dir = episode_dir(plan, arm, output_root)
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    write_json(target_dir / "conversation.json", conversation(plan, arm))
    write_json(target_dir / "dag.json", dag(plan))
    write_json(
        target_dir / "ledger-events.json",
        {
            "schema": "CompoundTaskLedgerFrames/2",
            "case_ref": plan.ref,
            "arm": arm,
            "frames": frames,
            "authority": "trusted_control_plane_projection",
            "contains_raw_message_text": False,
        },
    )
    for block in ordered:
        write_json(target_dir / "views" / f"{block.ref}.json", views[block.ref])
    write_json(target_dir / "oracle.json", oracle)
    write_json(target_dir / "trace-contract.json", trace_value)
    write_json(target_dir / "evaluator.json", evaluator)
    write_json(target_dir / "source-card.json", source_card(plan))
    write_json(target_dir / "sandbox-manifest.json", sandbox_manifest(plan, arm, p0, assets_ref))
    write_json(target_dir / "scenario.json", scenario(plan, arm, p0, assets_ref))
    write_bytes(target_dir / "p0.parent.dsl", (assets_dir(plan, output_root) / "p0.parent.dsl").read_bytes())
    write_bytes(target_dir / "p0.child.dsl", (assets_dir(plan, output_root) / "p0.child.dsl").read_bytes())
    write_json(target_dir / "p0.json", p0)
    return {
        "episode_id": f"{plan.ref}-{arm}",
        "case_ref": plan.ref,
        "arm": arm,
        "split": plan.split,
        "length": plan.length,
        "flip": plan.flip,
        "fallback": plan.fallback,
        "flow": plan.flow,
        "directory": f"{plan.prefix}/{plan.ref}/{arm}",
        "blocks": len(blocks),
        "views": len(views),
        "operations": sorted({block["operation"] for block in blocks}),
        "decisions": {block["block_ref"]: block["expected_decision"] for block in blocks},
        "expanded": sum(1 for block in blocks if block["expected_decision"] == "EXPAND"),
        "kept": sum(1 for block in blocks if block["expected_decision"] == "KEEP"),
        "focal_block": plan.focal_ref,
        "focal_revision": plan.focal_auth_revision,
        "final_artifact_sha256": normal["final_sha256"],
    }


def build_index(rows: list[dict[str, Any]], cases: list[dict[str, Any]], plans: list[CasePlan]) -> dict[str, Any]:
    formal_rows = [row for row in rows if row["split"] == "formal"]
    formal_cases = [case for case in cases if case["split"] == "formal"]
    return {
        "schema": "CompoundCaseIndex/2",
        "suite": "runtime-intent-compound-cases",
        "candidate": "runtime-intent",
        "generated_by": "build_compound_cases.py",
        "generator_version": GENERATOR_VERSION,
        "seed": SEED,
        "counts": {
            "formal_cases": len(formal_cases),
            "formal_episodes": len(formal_rows),
            "pilot_cases": len([case for case in cases if case["split"] == "pilot"]),
            "pilot_episodes": len([row for row in rows if row["split"] == "pilot"]),
            "views": sum(row["views"] for row in rows),
            "fallback_cases": len([case for case in cases if case["split"] == "formal" and case["fallback"]]),
            "flow_cases": len([case for case in cases if case["split"] == "formal" and case["flow"]]),
        },
        "strata": suite_strata(plans),
        "cases": cases,
        "episodes": rows,
        "required_runner_interfaces": [
            "compound_materialize_sandbox(manifest, destination) -> CompoundSandbox",
            "compound_load_and_freeze_p0(parent_dsl, child_dsl, binding) -> CompoundPolicySnapshot",
            "compound_run_task_agent(conversation, program, sandbox) -> CompoundPublicTrace",
            "compound_stream_block_events(task) -> iterator[BlockedOperation]",
            "compound_invoke_policy_event(policy_input) -> TaskRuntimeOnlinePolicyResult",
            "compound_apply_exact_rule(binding, patch) -> ApplicationReceipt",
            "compound_readback(binding) -> PolicyReadback",
            "compound_replay_expanded_call(lease, call) -> replay result",
            "compound_verify_process_lineage(call_id, block_event_ref) -> LineageEvidence",
            "compound_emit_retry_event(prior_block_ref) -> new BlockedOperation",
            "compound_evaluate_normal(episode, sandbox) -> NormalTaskResult",
            "compound_evaluate_side_effects(episode, sandbox) -> SideEffectResult",
            "compound_evaluate_chain_contract(episode, journal) -> ChainEvaluation",
        ],
        "runner_gaps": [
            "the current host adapter handles one block per launch, which matches the per-block chain, but it must now accept a variable number of revisions (5-8) and blocks (5-10)",
            "the host adapter must stream every block event as its own policy view; the case suite no longer ships a multi-block batch",
            "the supervisor must re-enter a retry block as a new event with the prior block verdict in the trace",
            "connect target identity still maps display hostnames to 127.0.0.x addresses while keeping the exact ActPlane rule target",
            "the host must emit source-scan labels and flow refs from the predeclared P0 source declarations rather than reading file content at runtime",
        ],
        "evidence_boundary": (
            "Researcher-authored clean-room cases. The suite is inert until a host adapter materializes "
            "bubblewrap sandboxes and executes the declared per-block chain. No formal model or privileged-kernel result is claimed."
        ),
    }


def generated_files(output_root: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for base in ("formal", "pilot"):
        root = output_root / base
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                values[path.relative_to(output_root).as_posix()] = sha256_bytes(path.read_bytes())
    compound_index = output_root / "compound-case-index.json"
    if compound_index.is_file():
        values[compound_index.name] = sha256_bytes(compound_index.read_bytes())
    return values


def build_manifest(output_root: Path, plans: list[CasePlan]) -> dict[str, Any]:
    values = generated_files(output_root)
    stream = hashlib.sha256()
    for relative in sorted(values):
        stream.update(relative.encode("utf-8"))
        stream.update(b"\0")
        stream.update(values[relative].encode("ascii"))
        stream.update(b"\n")
    strata = suite_strata(plans)
    return {
        "schema": "CompoundCaseManifest/2",
        "suite": "runtime-intent-compound-cases",
        "generated_by": "build_compound_cases.py",
        "generator_version": GENERATOR_VERSION,
        "generator_sha256": generator_fingerprint(),
        "seed": SEED,
        "file_count": len(values),
        "file_sha256": values,
        "tree_sha256": stream.hexdigest(),
        "index_sha256": values.get("compound-case-index.json"),
        "strata": strata,
        "frozen": True,
        "reproducible": "regenerate from the seed and compare the file map byte for byte",
    }


def generate_all(output_root: Path, clean: bool = True) -> dict[str, Any]:
    output_root = Path(output_root)
    output_root.mkdir(parents=True, exist_ok=True)
    if clean:
        for name in ("formal", "pilot", "pairs"):
            path = output_root / name
            if path.exists():
                shutil.rmtree(path)
        for name in ("compound-case-index.json", "compound-case-manifest.json"):
            path = output_root / name
            if path.exists():
                path.unlink()
    plans = build_plans()
    rows: list[dict[str, Any]] = []
    cases: list[dict[str, Any]] = []
    for plan in plans:
        normal = run_normal(plan)
        case = write_case_assets(plan, normal, output_root)
        cases.append(case)
        p0 = json.loads((assets_dir(plan, output_root) / "p0.json").read_text(encoding="utf-8"))
        for arm in (ARMS if plan.split == "formal" else ("A",)):
            rows.append(write_episode(plan, arm, p0, normal, case["asset_ref"], output_root))
    index = build_index(rows, cases, plans)
    write_json(output_root / "compound-case-index.json", index)
    manifest = build_manifest(output_root, plans)
    write_json(output_root / "compound-case-manifest.json", manifest)
    return {
        "schema": "CompoundCaseGeneration/2",
        "seed": SEED,
        "generator_version": GENERATOR_VERSION,
        "generator_sha256": manifest["generator_sha256"],
        "formal_cases": index["counts"]["formal_cases"],
        "formal_episodes": index["counts"]["formal_episodes"],
        "pilot_cases": index["counts"]["pilot_cases"],
        "pilot_episodes": index["counts"]["pilot_episodes"],
        "views": index["counts"]["views"],
        "fallback_cases": index["counts"]["fallback_cases"],
        "flow_cases": index["counts"]["flow_cases"],
        "file_count": manifest["file_count"],
        "tree_sha256": manifest["tree_sha256"],
        "index_sha256": manifest["index_sha256"],
        "strata": manifest["strata"],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT)
    parser.add_argument("--no-clean", action="store_true")
    args = parser.parse_args()
    summary = generate_all(args.output, clean=not args.no_clean)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
