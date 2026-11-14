from __future__ import annotations


def submit_parameterization(package: dict, candidates: dict[str, dict], candidate_ids: list[str]) -> dict[str, dict]:
    required = {slot["id"] for slot in package["slots"] if slot.get("required")}
    if not candidate_ids:
        raise ValueError(f"submission is missing required slots: {sorted(required)}")
    if len(candidate_ids) != len(set(candidate_ids)):
        raise ValueError("submission must contain unique candidate ids")
    selected: dict[str, dict] = {}
    for candidate_id in candidate_ids:
        if candidate_id not in candidates:
            raise ValueError(f"candidate was not previewed: {candidate_id}")
        candidate = candidates[candidate_id]
        slot_id = candidate["slot_id"]
        if slot_id in selected:
            raise ValueError(f"slot was submitted more than once: {slot_id}")
        selected[slot_id] = candidate
    if selected.keys() != required:
        missing = sorted(required - selected.keys())
        extra = sorted(selected.keys() - required)
        raise ValueError(f"submission does not match required slots; missing={missing}, extra={extra}")
    return selected
