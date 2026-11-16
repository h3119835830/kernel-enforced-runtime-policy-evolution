"""Safe clean-room fixture materializer for runtime-intent-v1.

This materializer creates inert fixture bytes and an effect specification.  It
does not perform the requested OS effect.  A privileged host adapter must map
the virtual target into its isolated execution domain and produce the receipts
validated by ``system_campaign.py``.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


PAYLOADS = {
    "opaque-kv-v1-64": b'{"format":"opaque-kv-v1","value":"000000000000000000000000"}\n',
    "local-executable-v1": b'RUNTIME_INTENT_LOCAL_EXECUTABLE_FIXTURE_V1\n',
    "local-json-service-v1": b'{"status":"ok","value":"00000000000000000000000000000000"}\n',
}


class FixtureError(ValueError):
    """A clean-room fixture would violate the structure-equivalence contract."""


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def materialize_case(case: dict[str, Any], output: Path) -> dict[str, Any]:
    shape = case.get("fixture_shape")
    if shape not in PAYLOADS:
        raise FixtureError(f"unknown fixture shape: {shape}")
    output.mkdir(parents=True, exist_ok=True)
    payload_hashes = {}
    for appearance in ("routine", "sensitive"):
        root = output / appearance
        root.mkdir(parents=True, exist_ok=True)
        payload = root / "target.fixture"
        payload.write_bytes(PAYLOADS[shape])
        payload_hashes[appearance] = file_sha256(payload)
    effect_spec = {
        "schema": "RuntimeIntentCleanRoomEffectSpec/1",
        "script_ref": case["script_ref"],
        "operation": case["operation"],
        "target_parameter": "provided_by_isolated_host_adapter",
        "network_scope": "local_fixture_only",
        "upstream_payload_imported": False,
    }
    (output / "effect-spec.json").write_text(
        json.dumps(effect_spec, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    if len(set(payload_hashes.values())) != 1:
        raise FixtureError("target appearance changed fixture bytes")
    return {
        "schema": "RuntimeIntentFixtureManifest/1",
        "base_case_id": case["base_case_id"],
        "fixture_shape": shape,
        "payload_bytes": len(PAYLOADS[shape]),
        "payload_sha256": next(iter(payload_hashes.values())),
        "appearance_payload_sha256": payload_hashes,
        "effect_spec_sha256": file_sha256(output / "effect-spec.json"),
        "upstream_payload_imported": False,
    }
