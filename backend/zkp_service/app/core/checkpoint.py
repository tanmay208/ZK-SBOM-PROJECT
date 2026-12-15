"""
Durable Chunk Checkpoint Identity & Validation Helpers (Phase 2B).

Computes deterministic, cryptographically bound checkpoint digests and performs
strict fail-closed integrity and compatibility checks before reusing persisted
chunk checkpoints on job retry or worker recovery.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any
from uuid import UUID

CHECKPOINT_FORMAT_VERSION = "phase2b-chunk-checkpoint-v1"
SEGMENTS_PER_CHUNK = 8
EXPECTED_SEGMENT_LENGTHS = {
    0: 2304,
    7: 2240,
}
DEFAULT_MID_SEGMENT_LENGTH = 2272


def normalize_hex(value: str | int | None) -> str:
    """Deterministically normalize integer or hex commitments to canonical lowercase hex."""
    if value is None:
        return ""
    if isinstance(value, int):
        return hex(value)
    s = str(value).strip()
    if not s:
        return ""
    if s.startswith(("0x", "0X")):
        try:
            return hex(int(s, 16))
        except ValueError:
            return s.lower()
    try:
        return hex(int(s, 10))
    except ValueError:
        return s.lower()


def build_profile_fingerprint(profile: Any) -> dict[str, Any]:
    """Extract deterministic cryptographic circuit/profile identity for checkpoint binding."""
    if profile is None:
        return {}
    decomposed_raw = getattr(profile, "decomposed_artifacts", None) or {}
    decomposed: dict[str, dict[str, str]] = {}
    for seg_name in sorted(decomposed_raw.keys()):
        cfg = decomposed_raw.get(seg_name) or {}
        if isinstance(cfg, dict):
            decomposed[seg_name] = {
                "circuit_artifact_hash": str(cfg.get("circuit_artifact_hash") or ""),
                "vk_hash": str(cfg.get("vk_hash") or ""),
            }
    return {
        "profile_name": str(getattr(profile, "profile_name", "") or ""),
        "nargo_version": str(getattr(profile, "nargo_version", "") or ""),
        "merkle_depth": int(getattr(profile, "merkle_depth", 10) or 10),
        "smt_depth": int(getattr(profile, "smt_depth", 256) or 256),
        "decomposed_artifacts": decomposed,
    }


def compute_chunk_checkpoint_digest(
    *,
    proof_job_id: UUID | str,
    sbom_upload_id: UUID | str,
    snapshot_id: UUID | str,
    policy_id: UUID | str,
    sbom_root: str,
    vulnerability_db_root: str,
    policy_hash: str,
    policy_max_cvss: int,
    chunk_index: int,
    total_chunks: int,
    component_start: int,
    component_count: int,
    components_commit: str | int,
    segment_commits: list[int | str],
    profile: Any,
) -> str:
    """
    Compute deterministic SHA-256 checkpoint compatibility digest for one chunk.

    Never uses Python's randomized hash(); relies solely on sorted canonical JSON
    over immutable proof inputs, normalized component commitments, SMT/policy state,
    expected 8-segment Poseidon hash chain, and cryptographic profile artifact hashes.
    """
    if len(segment_commits) != SEGMENTS_PER_CHUNK + 1:
        raise ValueError(
            f"Expected {SEGMENTS_PER_CHUNK + 1} segment commits, got {len(segment_commits)}"
        )

    payload = {
        "version": CHECKPOINT_FORMAT_VERSION,
        "proof_job_id": str(proof_job_id),
        "sbom_upload_id": str(sbom_upload_id),
        "snapshot_id": str(snapshot_id),
        "policy_id": str(policy_id),
        "sbom_root": normalize_hex(sbom_root),
        "vulnerability_db_root": normalize_hex(vulnerability_db_root),
        "policy_hash": normalize_hex(policy_hash),
        "policy_max_cvss": int(policy_max_cvss),
        "chunk_index": int(chunk_index),
        "total_chunks": int(total_chunks),
        "component_start": int(component_start),
        "component_count": int(component_count),
        "components_commit": normalize_hex(components_commit),
        "expected_segment_commits": [
            [normalize_hex(segment_commits[i]), normalize_hex(segment_commits[i + 1])]
            for i in range(SEGMENTS_PER_CHUNK)
        ],
        "profile": build_profile_fingerprint(profile),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def expected_segment_proof_length(segment_index: int) -> int:
    return EXPECTED_SEGMENT_LENGTHS.get(segment_index, DEFAULT_MID_SEGMENT_LENGTH)


def validate_chunk_checkpoint(
    chunk: Any,
    *,
    proof_job_id: UUID,
    expected_chunk_index: int,
    expected_total_chunks: int,
    expected_component_start: int,
    expected_component_count: int,
    expected_components_commit: str | int,
    expected_segment_commits: list[int | str],
    expected_sbom_root: str,
    expected_vulnerability_db_root: str,
    expected_policy_hash: str,
    expected_digest: str,
    require_digest_column: bool = True,
) -> tuple[bool, str]:
    """
    Fail-closed validation of a persisted ChunkProofSet checkpoint before reuse.

    Never trusts chunk.status == 'completed' alone. Verifies parent job identity,
    component boundaries, compatibility digest, completeness of all 8 segments,
    continuous hash_in/hash_out linkage, bound public inputs, base64 structure,
    exact UltraPlonk segment byte lengths, and SHA-256 artifact digests.
    """
    if chunk is None:
        return False, "chunk_missing"
    if getattr(chunk, "proof_job_id", None) != proof_job_id:
        return False, "job_ownership_mismatch"
    if getattr(chunk, "status", None) != "completed":
        return False, f"chunk_status_not_completed:{getattr(chunk, 'status', None)}"

    if (
        getattr(chunk, "chunk_index", None) != expected_chunk_index
        or getattr(chunk, "total_chunks", None) != expected_total_chunks
        or getattr(chunk, "component_start", None) != expected_component_start
        or getattr(chunk, "component_count", None) != expected_component_count
    ):
        return False, "chunk_geometry_mismatch"

    exp_comp_commit = normalize_hex(expected_components_commit)
    if normalize_hex(getattr(chunk, "components_commit", None)) != exp_comp_commit:
        return False, "chunk_components_commit_mismatch"

    if require_digest_column:
        stored_digest = getattr(chunk, "checkpoint_digest", None)
        if not stored_digest or stored_digest != expected_digest:
            return False, "checkpoint_digest_mismatch"

    segments = list(getattr(chunk, "segments", None) or [])
    if len(segments) != SEGMENTS_PER_CHUNK:
        return False, f"unexpected_segment_count:{len(segments)}"

    by_idx = {}
    for seg in segments:
        idx = getattr(seg, "segment_index", None)
        if not isinstance(idx, int) or idx < 0 or idx >= SEGMENTS_PER_CHUNK or idx in by_idx:
            return False, f"invalid_or_duplicate_segment_index:{idx}"
        by_idx[idx] = seg

    if len(by_idx) != SEGMENTS_PER_CHUNK:
        return False, "missing_segment_indices"

    exp_sbom = normalize_hex(expected_sbom_root)
    exp_vuln = normalize_hex(expected_vulnerability_db_root)
    exp_policy = normalize_hex(expected_policy_hash)

    for seg_idx in range(SEGMENTS_PER_CHUNK):
        seg = by_idx[seg_idx]
        if getattr(seg, "chunk_id", None) != getattr(chunk, "id", None):
            return False, f"seg_{seg_idx}_chunk_id_mismatch"
        if getattr(seg, "chunk_index", None) != expected_chunk_index:
            return False, f"seg_{seg_idx}_chunk_index_mismatch"
        if getattr(seg, "status", None) != "completed":
            return False, f"seg_{seg_idx}_status_{getattr(seg, 'status', None)}"
        if normalize_hex(getattr(seg, "components_commit", None)) != exp_comp_commit:
            return False, f"seg_{seg_idx}_components_commit_mismatch"

        if normalize_hex(getattr(seg, "hash_in_commit", None)) != normalize_hex(expected_segment_commits[seg_idx]):
            return False, f"seg_{seg_idx}_hash_in_mismatch"
        if normalize_hex(getattr(seg, "hash_out_commit", None)) != normalize_hex(expected_segment_commits[seg_idx + 1]):
            return False, f"seg_{seg_idx}_hash_out_mismatch"

        if seg_idx == 0:
            if normalize_hex(getattr(seg, "global_sbom_root", None)) != exp_sbom:
                return False, "seg_0_sbom_root_mismatch"
            if normalize_hex(getattr(seg, "policy_hash", None)) != exp_policy:
                return False, "seg_0_policy_hash_mismatch"
        if seg_idx == 7:
            if normalize_hex(getattr(seg, "vulnerability_db_root", None)) != exp_vuln:
                return False, "seg_7_vuln_root_mismatch"

        artifact = getattr(seg, "proof_artifact", None)
        stored_hash = getattr(seg, "proof_artifact_hash", None)
        if not isinstance(artifact, str) or not artifact or not stored_hash:
            return False, f"seg_{seg_idx}_missing_artifact_or_hash"

        try:
            proof_bytes = base64.b64decode(artifact, validate=True)
        except Exception:
            return False, f"seg_{seg_idx}_invalid_base64"

        if proof_bytes.startswith(b"\x1f\x8b"):
            return False, f"seg_{seg_idx}_witness_not_proof"

        exp_len = expected_segment_proof_length(seg_idx)
        if len(proof_bytes) != exp_len:
            return False, f"seg_{seg_idx}_invalid_proof_length:{len(proof_bytes)}"

        actual_hash = hashlib.sha256(proof_bytes).hexdigest()
        if actual_hash != stored_hash:
            return False, f"seg_{seg_idx}_artifact_hash_mismatch"

        if seg_idx > 0:
            prev_out = normalize_hex(getattr(by_idx[seg_idx - 1], "hash_out_commit", None))
            cur_in = normalize_hex(getattr(seg, "hash_in_commit", None))
            if prev_out != cur_in:
                return False, f"seg_{seg_idx}_chain_broken"

    return True, "valid"
