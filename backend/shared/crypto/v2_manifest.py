"""
V2 Artifact Manifest & Versioning Contract (Milestone 5B).

Provides canonical JSON serialization, SHA-256 manifest digest binding,
explicit pending-artifact representation (without inventing hashes), and
strict V1/V2 isolation.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

V2_PROTOCOL_VERSION = "2.0"
V2_CIRCUIT_FAMILY = "v2_dynamic_depth_32"
V2_PUBLIC_INPUT_SCHEMA_VERSION = "v2"
V2_PROOF_SYSTEM = "ultraplonk"
V2_HASH_PROFILE = "bn254_poseidon_v2"
V2_SUPPORTED_DEPTHS = frozenset({5, 7, 10, 12})
V1_CIRCUIT_FAMILIES = frozenset({"v1_fixed_32", "prod", "dev"})


def canonical_manifest_json(payload: dict[str, Any]) -> str:
    """Serialize manifest payload deterministically without manifest_digest."""
    body = {k: v for k, v in payload.items() if k != "manifest_digest"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_manifest_digest(payload: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over canonical manifest JSON."""
    raw = canonical_manifest_json(payload).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_v2_artifact_manifest(
    *,
    circuit_version: str = "2.0.0",
    depth_classes: tuple[int, ...] = (5, 7, 10, 12),
    nargo_version: str = "0.32.0",
    barretenberg_version: str = "0.46.1",
    policy_profile: str = "policy_v2_domain_7field",
    crypto_profile: str = "v2_pending_5c",
    artifacts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Build a deterministic V2 artifact manifest.
    Uncompiled V2 circuits are explicitly marked `pending_milestone_5c` with
    null artifact/VK hashes rather than fabricated hashes.
    """
    if artifacts is None:
        artifacts = []
        for d in depth_classes:
            if d not in V2_SUPPORTED_DEPTHS:
                raise ValueError(f"Unsupported depth class: {d}")
            artifacts.append(
                {
                    "segment_id": f"segment_init_v2_d{d}",
                    "supported_depth": d,
                    "chunk_size": 32,
                    "smt_depth": 256,
                    "expected_proof_bytes": 2400,
                    "artifact_status": "pending_milestone_5c",
                    "compiled_artifact_sha256": None,
                    "vk_sha256": None,
                }
            )
        for seg_id, exp_bytes in (("segment_mid_v2", 2304), ("segment_final_v2", 2272)):
            artifacts.append(
                {
                    "segment_id": seg_id,
                    "supported_depth": None,
                    "chunk_size": 32,
                    "smt_depth": 256,
                    "expected_proof_bytes": exp_bytes,
                    "artifact_status": "pending_milestone_5c",
                    "compiled_artifact_sha256": None,
                    "vk_sha256": None,
                }
            )

    manifest: dict[str, Any] = {
        "protocol_version": V2_PROTOCOL_VERSION,
        "circuit_family": V2_CIRCUIT_FAMILY,
        "circuit_version": circuit_version,
        "public_input_schema_version": V2_PUBLIC_INPUT_SCHEMA_VERSION,
        "proof_system": V2_PROOF_SYSTEM,
        "nargo_version": nargo_version,
        "barretenberg_version": barretenberg_version,
        "hash_profile": V2_HASH_PROFILE,
        "policy_profile": policy_profile,
        "crypto_profile": crypto_profile,
        "supported_depths": sorted(depth_classes),
        "artifacts": artifacts,
    }
    manifest["manifest_digest"] = compute_manifest_digest(manifest)
    return manifest


def validate_v2_artifact_manifest(manifest: dict[str, Any]) -> None:
    """Strictly validate a V2 artifact manifest and reject V1/tampered/unsupported manifests."""
    if not isinstance(manifest, dict):
        raise ValueError("Manifest must be a dict")

    required_keys = (
        "protocol_version",
        "circuit_family",
        "circuit_version",
        "public_input_schema_version",
        "proof_system",
        "nargo_version",
        "barretenberg_version",
        "hash_profile",
        "policy_profile",
        "crypto_profile",
        "artifacts",
        "manifest_digest",
    )
    for k in required_keys:
        if k not in manifest or manifest[k] in (None, ""):
            raise ValueError(f"Manifest missing required field: {k}")

    if manifest["circuit_family"] in V1_CIRCUIT_FAMILIES or manifest["circuit_family"] != V2_CIRCUIT_FAMILY:
        raise ValueError(f"Unsupported or non-V2 circuit_family: {manifest['circuit_family']!r}")
    if manifest["protocol_version"] != V2_PROTOCOL_VERSION:
        raise ValueError(f"Unsupported protocol_version: {manifest['protocol_version']!r}")
    if manifest["public_input_schema_version"] != V2_PUBLIC_INPUT_SCHEMA_VERSION:
        raise ValueError(f"Unsupported public_input_schema_version: {manifest['public_input_schema_version']!r}")
    if manifest["proof_system"] != V2_PROOF_SYSTEM:
        raise ValueError(f"Unsupported proof_system: {manifest['proof_system']!r}")
    if manifest["hash_profile"] != V2_HASH_PROFILE:
        raise ValueError(f"Unsupported hash_profile: {manifest['hash_profile']!r}")

    if not isinstance(manifest["manifest_digest"], str) or not _SHA256_HEX_RE.match(manifest["manifest_digest"]):
        raise ValueError("manifest_digest must be a 64-character lowercase hex SHA-256 string")

    expected_digest = compute_manifest_digest(manifest)
    if manifest["manifest_digest"] != expected_digest:
        raise ValueError("Manifest digest mismatch: manifest may have been tampered with")

    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, list) or not artifacts:
        raise ValueError("Manifest artifacts must be a non-empty list")
    for art in artifacts:
        if art.get("artifact_status") not in ("pending_milestone_5c", "compiled_verified"):
            raise ValueError(f"Invalid artifact_status: {art.get('artifact_status')!r}")
        exp_bytes = art.get("expected_proof_bytes")
        if exp_bytes is not None:
            if isinstance(exp_bytes, bool) or not isinstance(exp_bytes, int) or exp_bytes <= 0:
                raise ValueError(f"Invalid expected_proof_bytes: {exp_bytes!r}")
        meas_bytes = art.get("measured_proof_bytes")
        if meas_bytes is not None:
            if isinstance(meas_bytes, bool) or not isinstance(meas_bytes, int) or meas_bytes <= 0:
                raise ValueError(f"Invalid measured_proof_bytes: {meas_bytes!r}")
            if exp_bytes is not None and meas_bytes != exp_bytes:
                raise ValueError(
                    f"measured_proof_bytes ({meas_bytes}) does not match expected_proof_bytes ({exp_bytes}) "
                    f"for {art.get('segment_id')!r}"
                )
        if art["artifact_status"] == "compiled_verified":
            acir_hash = art.get("compiled_artifact_sha256")
            vk_hash = art.get("vk_sha256")
            if not acir_hash or not vk_hash:
                raise ValueError("compiled_verified artifact must include compiled_artifact_sha256 and vk_sha256")
            if not isinstance(acir_hash, str) or not _SHA256_HEX_RE.match(acir_hash):
                raise ValueError(
                    f"compiled_artifact_sha256 must be a 64-character lowercase hex SHA-256 string for {art.get('segment_id')!r}"
                )
            if not isinstance(vk_hash, str) or not _SHA256_HEX_RE.match(vk_hash):
                raise ValueError(
                    f"vk_sha256 must be a 64-character lowercase hex SHA-256 string for {art.get('segment_id')!r}"
                )
        sample_hash = art.get("sample_proof_sha256")
        if sample_hash is not None:
            if not isinstance(sample_hash, str) or not _SHA256_HEX_RE.match(sample_hash):
                raise ValueError(
                    f"sample_proof_sha256 must be a 64-character lowercase hex SHA-256 string for {art.get('segment_id')!r}"
                )
