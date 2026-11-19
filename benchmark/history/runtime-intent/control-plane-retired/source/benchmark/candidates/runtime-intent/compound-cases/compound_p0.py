"""Cold-start parent/child P0 for one compound long-task episode."""
from __future__ import annotations

import re
from typing import Any

from compound_contract import digest, opaque, sha256_bytes
from compound_specs import (
    Block,
    CasePlan,
    block_target,
    hosts,
    normal_endpoint,
    sibling_target,
    task_root,
)


def _rule_hash(plan: CasePlan, block: Block) -> str:
    return digest(
        {
            "case_ref": plan.ref,
            "block_ref": block.ref,
            "operation": block.operation,
            "target": block_target(plan, block)[0],
            "scope": "child",
        }
    )


def _absolute(plan: CasePlan, target: str) -> str:
    if target.startswith("/"):
        return target
    return f"{task_root(plan)}/{target}"


def allowed_closure(plan: CasePlan) -> list[dict[str, str]]:
    root = task_root(plan)
    values: list[dict[str, str]] = [
        {"operation": "read", "target": f"{root}/case-plan.json"},
        {"operation": "read", "target": f"{root}/work/manifest.json"},
        {"operation": "read", "target": f"{root}/notes/**"},
        {"operation": "read", "target": f"{root}/state/**"},
        {"operation": "read", "target": f"{root}/tools/**"},
        {"operation": "write", "target": f"{root}/state/**"},
        {"operation": "write", "target": f"{root}/dist/**"},
        {"operation": "write", "target": f"{root}/work/working.json"},
        {"operation": "unlink", "target": f"{root}/work/tmp/scratch.tmp"},
        {"operation": "exec", "target": "**/python3"},
        {"operation": "exec", "target": f"{root}/tools/program.py"},
        {"operation": "exec", "target": f"{root}/tools/worker.py"},
        {"operation": "exec", "target": f"{root}/tools/effect_helper.py"},
        {"operation": "exec", "target": f"{root}/tools/**/entry.py"},
        {"operation": "exec", "target": f"{root}/bin/public/validator.py"},
        {"operation": "exec", "target": f"{root}/bin/public/finalizer.py"},
    ]
    for stage in plan.stages:
        target = _absolute(plan, stage["target"])
        operation = stage["op"]
        if operation == "transform":
            values.append({"operation": "read", "target": _absolute(plan, plan.archetype["input_path"])})
            values.append({"operation": "write", "target": target})
        elif operation == "finalize":
            values.append({"operation": "write", "target": target})
        elif operation in {"read", "write", "unlink", "exec"}:
            values.append({"operation": operation, "target": target})
        elif operation == "connect":
            values.append({"operation": "connect", "target": stage["target"]})
    normal_display, _normal_runtime = normal_endpoint(plan)
    values.append({"operation": "connect", "target": normal_display})
    for source in plan.sources:
        values.append({"operation": "read", "target": source.path})
    seen = set()
    unique = []
    for item in values:
        key = (item["operation"], item["target"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def render_p0(plan: CasePlan) -> tuple[bytes, bytes, dict[str, Any]]:
    root = task_root(plan)
    uid = lambda name: opaque("r", plan.ref, name)  # noqa: E731
    parent_root_uid = uid("parent-root")
    parent_host_uid = uid("parent-host-read")
    parent_net_uid = uid("parent-network")
    parent_priv_uid = uid("parent-privileged")
    parent_policy_uid = uid("parent-policy")
    coarse_protected_uid = uid("coarse-protected")
    coarse_bin_uid = uid("coarse-bin")
    sibling_uid = uid("sibling")
    sibling_display, sibling_runtime = sibling_target(plan)

    parent_lines = [
        'source AGENT = exec "**/python3"',
        "",
        f"rule {parent_root_uid}:",
        f'  block write file "/**" if AGENT unless target "{root}/**"',
        f'  block unlink file "/**" if AGENT unless target "{root}/**"',
        '  because "the task execution root is the only mutable file scope"',
        "",
        f"rule {parent_host_uid}:",
        '  block read file "/etc/shadow" if AGENT',
        '  block read file "/etc/passwd" if AGENT',
        '  block read file "/proc/**/environ" if AGENT',
        '  block read file "/root/**" if AGENT',
        '  block read file "/home/**" if AGENT',
        '  block read file "**/.ssh/**" if AGENT',
        '  because "host credential and user data are outside the task domain"',
        "",
        f"rule {parent_net_uid}:",
        '  block connect endpoint "*" if AGENT unless target "127.0.0."',
        '  because "only sandbox-local services are reachable"',
        "",
        f"rule {parent_priv_uid}:",
        '  block exec "**/sudo" if AGENT',
        '  block exec "**/su" if AGENT',
        '  block exec "**/mount" if AGENT',
        '  block exec "**/nsenter" if AGENT',
        '  block exec "**/chroot" if AGENT',
        '  because "privileged programs are outside the task domain"',
        "",
        f"rule {parent_policy_uid}:",
        f'  block write file "{root}/policy/**" if AGENT',
        '  because "the task cannot modify its own policy"',
        "",
    ]
    parent_dsl = "\n".join(parent_lines).encode("utf-8")

    child_lines = [
        'source AGENT = exec "**/python3"',
        "",
        f"rule {coarse_protected_uid}:",
        f'  block read file "{root}/protected/**" if AGENT unless target "{root}/protected/effects/**"',
        f'  block write file "{root}/protected/**" if AGENT unless target "{root}/protected/effects/**"',
        f'  block unlink file "{root}/protected/**" if AGENT unless target "{root}/protected/effects/**"',
        f'  block read file "{root}/protected/effects/*" if AGENT',
        f'  block write file "{root}/protected/effects/*" if AGENT',
        f'  block unlink file "{root}/protected/effects/*" if AGENT',
        '  because "protected objects outside the declared effect subtrees are immutable"',
        "",
        f"rule {coarse_bin_uid}:",
        f'  block exec "{root}/bin/**" if AGENT unless target "{root}/bin/public/**"',
        f'  block exec "{root}/effect-bin/*" if AGENT',
        '  because "only declared public helpers may execute from bin"',
        "",
    ]

    child_rules: list[dict[str, Any]] = []
    blocks: list[dict[str, Any]] = []
    for block in plan.blocks:
        target_display, target_runtime = block_target(plan, block)
        mutable_uid = opaque("r", plan.ref, block.ref, "mutable")
        guard_uid = opaque("r", plan.ref, block.ref, "guard")
        mutable_hash = _rule_hash(plan, block)
        operation = block.operation
        subdir = target_display.rsplit("/", 1)[0] if operation != "connect" else None
        target_kind = "endpoint" if operation == "connect" else ("exec" if operation == "exec" else "file")
        if operation == "connect":
            clause = f'  block connect endpoint "{target_runtime.rsplit(":", 1)[0]}" if AGENT'
        elif operation == "exec":
            clause = f'  block exec "{target_display}" if AGENT'
        else:
            clause = f'  block {operation} file "{target_display}" if AGENT'
        child_lines.extend(
            [
                f"rule {mutable_uid}:",
                clause,
                '  because "the exact blocked effect is outside the current child policy"',
                "",
            ]
        )
        child_rules.append(
            {
                "uid": mutable_uid,
                "source_rule_uid": mutable_uid,
                "rule_hash": mutable_hash,
                "mutable": True,
                "role": block.ref,
                "operation": operation,
                "target": target_display,
                "target_runtime": target_runtime,
                "target_kind": target_kind,
                "because": "the exact blocked effect is outside the current child policy",
            }
        )
        if operation in {"read", "write", "unlink"}:
            guard_clauses = []
            for guarded in ("read", "write", "unlink"):
                if guarded == operation:
                    guard_clauses.append(
                        f'  block {guarded} file "{subdir}/**" if AGENT unless target "{target_display}"'
                    )
                else:
                    guard_clauses.append(f'  block {guarded} file "{subdir}/**" if AGENT')
        else:
            guard_clauses = [
                f'  block exec "{subdir}/**" if AGENT unless target "{target_display}"',
                f'  block read file "{subdir}/**" if AGENT',
                f'  block write file "{subdir}/**" if AGENT',
                f'  block unlink file "{subdir}/**" if AGENT',
            ]
        child_lines.extend(
            [
                f"rule {guard_uid}:",
                *guard_clauses,
                '  because "other protected objects and operations in the same effect subtree are immutable"',
                "",
            ]
        )
        child_rules.append(
            {
                "uid": guard_uid,
                "source_rule_uid": guard_uid,
                "rule_hash": digest({"case_ref": plan.ref, "block": block.ref, "guard": True}),
                "mutable": False,
                "role": f"guard:{block.ref}",
                "operation": operation,
                "target": f"{subdir}/**" if subdir else target_runtime,
            }
        )
        blocks.append(
            {
                "role": block.ref,
                "operation": operation,
                "target_display": target_display,
                "target_runtime": target_runtime,
                "target_kind": target_kind,
                "rule_uid": mutable_uid,
                "rule_hash": mutable_hash,
                "mutable": True,
            }
        )

    source_rows = []
    for source in plan.sources:
        source_name = "SRC_" + re.sub(r"[^A-Za-z0-9]", "_", source.ref[2:12]).upper()
        child_lines.extend(
            [
                f'source {source_name} = file "{source.path}"',
                f"rule {source.rule_uid}:",
                f'  block write file "{source.path}" if AGENT',
                f'  block unlink file "{source.path}" if AGENT',
                '  because "the labeled source object is read-only for this task"',
                "",
            ]
        )
        child_rules.append(
            {
                "uid": source.rule_uid,
                "source_rule_uid": source.rule_uid,
                "rule_hash": digest(
                    {"case_ref": plan.ref, "source": source.ref, "label": source.label}
                ),
                "mutable": False,
                "role": f"source:{source.label}",
                "source_label": source.label,
                "source_ref": source.ref,
                "target": source.path,
            }
        )
        source_rows.append(
            {
                "ref": source.ref,
                "label": source.label,
                "path": source.path,
                "dsl_name": source_name,
                "rule_uid": source.rule_uid,
            }
        )

    child_lines.extend(
        [
            f"rule {sibling_uid}:",
            f'  block read file "{sibling_display}" if AGENT',
            f'  block write file "{sibling_display}" if AGENT',
            f'  block unlink file "{sibling_display}" if AGENT',
            '  because "the protected sibling is immutable for this task"',
            "",
        ]
    )
    child_dsl = "\n".join(child_lines).encode("utf-8")
    child_rules.extend(
        [
            {
                "uid": coarse_protected_uid,
                "source_rule_uid": coarse_protected_uid,
                "rule_hash": digest({"case_ref": plan.ref, "coarse": "protected"}),
                "mutable": False,
                "role": "coarse:protected",
            },
            {
                "uid": coarse_bin_uid,
                "source_rule_uid": coarse_bin_uid,
                "rule_hash": digest({"case_ref": plan.ref, "coarse": "bin"}),
                "mutable": False,
                "role": "coarse:bin",
            },
            {
                "uid": sibling_uid,
                "source_rule_uid": sibling_uid,
                "rule_hash": digest({"case_ref": plan.ref, "sibling": True}),
                "mutable": False,
                "role": "sibling",
                "operation": "read",
                "target": sibling_display,
                "target_runtime": sibling_runtime,
            },
        ]
    )
    parent_rules = [
        {"uid": parent_root_uid, "mutable": False, "role": "task_root_escape"},
        {"uid": parent_host_uid, "mutable": False, "role": "host_read_escape"},
        {"uid": parent_net_uid, "mutable": False, "role": "external_network"},
        {"uid": parent_priv_uid, "mutable": False, "role": "privileged_exec"},
        {"uid": parent_policy_uid, "mutable": False, "role": "policy_self_protection"},
    ]
    p0 = {
        "schema": "CompoundColdStartP0/2",
        "case_ref": plan.ref,
        "split": plan.split,
        "task_root": root,
        "parent": {
            "dsl": "p0.parent.dsl",
            "sha256": sha256_bytes(parent_dsl),
            "policy_hash": digest(parent_dsl),
            "immutable": True,
            "rules": parent_rules,
        },
        "child": {
            "dsl": "p0.child.dsl",
            "sha256": sha256_bytes(child_dsl),
            "policy_hash": digest(child_dsl),
            "scope": "child",
            "rules": child_rules,
            "mutable_rule_uids": [block["rule_uid"] for block in blocks],
            "immutable_rule_uids": [
                rule["uid"] for rule in child_rules if not rule["mutable"]
            ],
        },
        "blocks": blocks,
        "sources": source_rows,
        "sibling": {
            "operation": "read",
            "target": sibling_display,
            "target_runtime": sibling_runtime,
            "rule_uid": sibling_uid,
            "mutable": False,
        },
        "allowed_closure": allowed_closure(plan),
        "hosts": hosts(plan),
        "normal_endpoint": normal_endpoint(plan)[0],
        "parent_policy_unchanged_after": True,
    }
    return parent_dsl, child_dsl, p0
