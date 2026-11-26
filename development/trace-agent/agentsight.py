"""Read-only adapter for a host-owned AgentSight capture at one attributed denial."""
from dataclasses import dataclass
from itertools import pairwise
from pathlib import PurePosixPath

from policy_llm import PolicyContractError


@dataclass(frozen=True)
class CaptureWindow:
    source_id: str
    task_binding: dict
    call_id: str
    block_id: str
    admitted_ns: int
    visible_until_ns: int
    # Host-attested chain from the admitted worker to the denied process.
    # Each pair identifies a PID and the kernel timestamp of its EXEC.
    process_chain: tuple[tuple[int, int], ...]
    complete: bool
    exclusive_call: bool
    workspace_roots: tuple[str, ...]


def evidence_for(payload, window, rows):
    item = payload["blocked_operation"]
    block = item["block_event"]
    cutoff = block.get("kernel_monotonic_ns")
    chain = window.process_chain
    if (window.task_binding != payload["task_binding"] or window.call_id != item["tool_call"]["id"]
            or window.block_id != block["id"] or not window.source_id or type(cutoff) is not int
            or type(window.admitted_ns) is not int or type(window.visible_until_ns) is not int
            or not 0 <= window.admitted_ns <= window.visible_until_ns <= cutoff
            or type(window.complete) is not bool or window.exclusive_call is not True
            or not chain or chain[-1][0] != block.get("pid")
            or len({pid for pid, _ in chain}) != len(chain)
            or any(type(pid) is not int or pid <= 0 or type(ts) is not int or not 0 <= ts <= cutoff
                   for pid, ts in chain)
            or any(parent[1] > child[1] for parent, child in pairwise(chain))):
        raise PolicyContractError("capture window does not bind the current call, process and block")
    roots = tuple(PurePosixPath(root) for root in window.workspace_roots)
    if not roots or any(not root.is_absolute() or root == PurePosixPath("/") or ".." in root.parts for root in roots):
        raise PolicyContractError("file queries require bounded workspace roots")
    starts = dict(chain)
    executions = {}
    files = []
    ambiguous = False
    incomplete = not window.complete
    for line, row in enumerate(rows, 1):
        pid = row.get("pid")
        if pid not in starts:
            continue
        ts, arrival = row.get("timestamp"), row.get("received_ns")
        if type(ts) is not int or type(arrival) is not int or arrival < ts:
            incomplete = True
            continue
        if ts < starts[pid] or ts > cutoff or arrival > window.visible_until_ns:
            continue
        ref = f"{window.source_id}#L{line}"
        kind = row.get("event")
        if kind == "EXEC":
            if ts != starts[pid] or pid in executions:
                ambiguous = True
            executions[pid] = {"id": ref, "kind": "agentsight_exec", "pid": pid,
                               "ppid": row.get("ppid"), "filename": row.get("filename"),
                               "timestamp": ts, "received_ns": arrival}
        elif kind == "EXIT":
            # The source has no fork/birth identity for the next owner of this PID.
            ambiguous = True
        elif kind == "FILE_OPEN" and ts >= window.admitted_ns:
            if (row.get("path_error") or not isinstance(row.get("filepath"), str)
                    or not row["filepath"] or "read" not in row or "write" not in row):
                incomplete = True
                continue
            path = PurePosixPath(row["filepath"])
            if ".." in path.parts or not any(path.is_relative_to(root) for root in roots):
                continue
            files.append({"id": ref, "kind": "agentsight_file_open", "pid": pid,
                          "filepath": row["filepath"], "read": row["read"], "write": row["write"],
                          "timestamp": ts, "received_ns": arrival})
    if (ambiguous or set(executions) != set(starts)
            or any(executions[child[0]]["ppid"] != parent[0] for parent, child in pairwise(chain))):
        return {"process_chain": ("incomplete", []), "file_opens": ("incomplete", [])}
    files.sort(key=lambda row: row["timestamp"])
    status = "incomplete" if incomplete else "records"
    file_status = "incomplete" if incomplete or len(files) > 32 else ("records" if files else "empty")
    return {"process_chain": (status, [executions[pid] for pid, _ in chain]),
            "file_opens": (file_status, files[-32:])}
