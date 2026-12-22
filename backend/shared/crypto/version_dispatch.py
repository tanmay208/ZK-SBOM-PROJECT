"""
Explicit V1/V2 Versioned Dispatch Registry (Phase 5C-4 / MP69).

Provides fail-closed protocol/circuit/schema/artifact resolution and
no-fallback proving/verification dispatch between:
  - Protocol "1.0" (frozen V1 fixed-depth: MASTER_SEGMENT_32/, profile.json)
  - Protocol "2.0" (accepted V2 dynamic-depth: V2_CIRCUITS/, v2_manifest.json)

Invariants:
  1. Missing, malformed, or unsupported versions fail closed (never default to V1).
  2. Cross-version combinations (V1 proof + V2 VK, V2 proof + V1 VK,
     schema/version mismatches, circuit-ID/version mismatches) are rejected.
  3. Untrusted client-supplied filesystem paths can never override trusted
     manifest/profile artifact mappings.
  4. Failed prove/verify operations never fall back to the other protocol version.
  5. Off-circuit preconditions (complete chunk coverage, cross-segment chaining,
     canonical ordering, frozen snapshot consistency, advisory deduplication/sorting,
     and policy_min_coverage_pct evaluation) remain verification-service duties.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, TypeVar

from shared.crypto.v2_manifest import (
    V2_CIRCUIT_FAMILY,
    V2_PROTOCOL_VERSION,
    V2_PUBLIC_INPUT_SCHEMA_VERSION,
    validate_v2_artifact_manifest,
)

T = TypeVar("T")

V1_PROTOCOL_VERSION = "1.0"
V1_CIRCUIT_FAMILY = "v1_fixed_32"
V1_PUBLIC_INPUT_SCHEMA_VERSION = "v1"
V1_PROOF_BODY_BYTES = 2144
V2_PROOF_BODY_BYTES = 2144

SUPPORTED_PROTOCOL_VERSIONS = frozenset({V1_PROTOCOL_VERSION, V2_PROTOCOL_VERSION})
SUPPORTED_SEGMENT_ROLES = frozenset({"init", "mid", "final"})
V2_SUPPORTED_DEPTHS = (5, 7, 10, 12)

EXPECTED_SCHEMA_BY_PROTOCOL: dict[str, str] = {
    V1_PROTOCOL_VERSION: V1_PUBLIC_INPUT_SCHEMA_VERSION,
    V2_PROTOCOL_VERSION: V2_PUBLIC_INPUT_SCHEMA_VERSION,
}

# Frozen V1 topology (MASTER_SEGMENT_32/)
V1_SEGMENT_TOPOLOGY: dict[str, dict[str, Any]] = {
    "segment_init_32": {
        "role": "init",
        "depth_class": 10,
        "num_public_inputs": 5,
        "expected_proof_bytes": (5 * 32) + V1_PROOF_BODY_BYTES,  # 2304
    },
    "segment_mid_32": {
        "role": "mid",
        "depth_class": None,
        "num_public_inputs": 4,
        "expected_proof_bytes": (4 * 32) + V1_PROOF_BODY_BYTES,  # 2272
    },
    "segment_final_32": {
        "role": "final",
        "depth_class": None,
        "num_public_inputs": 3,
        "expected_proof_bytes": (3 * 32) + V1_PROOF_BODY_BYTES,  # 2240
    },
}

# Accepted V2 topology (V2_CIRCUITS/ — verified empirically in MP66 / accepted in MP67)
V2_SEGMENT_TOPOLOGY: dict[str, dict[str, Any]] = {
    "segment_init_v2_d5": {
        "role": "init",
        "depth_class": 5,
        "num_public_inputs": 8,
        "expected_proof_bytes": (8 * 32) + V2_PROOF_BODY_BYTES,  # 2400
    },
    "segment_init_v2_d7": {
        "role": "init",
        "depth_class": 7,
        "num_public_inputs": 8,
        "expected_proof_bytes": (8 * 32) + V2_PROOF_BODY_BYTES,  # 2400
    },
    "segment_init_v2_d10": {
        "role": "init",
        "depth_class": 10,
        "num_public_inputs": 8,
        "expected_proof_bytes": (8 * 32) + V2_PROOF_BODY_BYTES,  # 2400
    },
    "segment_init_v2_d12": {
        "role": "init",
        "depth_class": 12,
        "num_public_inputs": 8,
        "expected_proof_bytes": (8 * 32) + V2_PROOF_BODY_BYTES,  # 2400
    },
    "segment_mid_v2": {
        "role": "mid",
        "depth_class": None,
        "num_public_inputs": 5,
        "expected_proof_bytes": (5 * 32) + V2_PROOF_BODY_BYTES,  # 2304
    },
    "segment_final_v2": {
        "role": "final",
        "depth_class": None,
        "num_public_inputs": 4,
        "expected_proof_bytes": (4 * 32) + V2_PROOF_BODY_BYTES,  # 2272
    },
}

_ALL_V1_SEGMENTS = frozenset(V1_SEGMENT_TOPOLOGY.keys())
_ALL_V2_SEGMENTS = frozenset(V2_SEGMENT_TOPOLOGY.keys())


class VersionDispatchError(ValueError):
    """Raised when version, role, depth, circuit ID, or artifact metadata is invalid."""


class CrossVersionError(VersionDispatchError):
    """Raised on any attempted V1/V2 cross-version mixing or mismatch."""


class UntrustedArtifactPathError(VersionDispatchError):
    """Raised when an untrusted caller attempts to override trusted artifact paths."""


@dataclass(frozen=True)
class DispatchedCircuitSpec:
    protocol_version: str
    circuit_family: str
    public_input_schema_version: str
    segment_role: str
    segment_id: str
    depth_class: int | None
    num_public_inputs: int
    expected_proof_bytes: int
    acir_path: str
    vk_path: str
    acir_sha256: str
    vk_sha256: str
    manifest_digest: str | None
    crypto_profile: str


def _default_project_root() -> Path:
    # backend/shared/crypto/version_dispatch.py -> E:\Main Project
    return Path(__file__).resolve().parents[3]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _assert_contained_within(candidate: Path, trusted_root: Path) -> Path:
    resolved_root = trusted_root.resolve()
    resolved_candidate = candidate.resolve()
    try:
        resolved_candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise UntrustedArtifactPathError(
            f"Resolved artifact path escapes trusted root: {resolved_root}"
        ) from exc
    return resolved_candidate


def validate_protocol_version(protocol_version: Any) -> str:
    """Strictly validate an explicit protocol version ('1.0' or '2.0'). Never defaults."""
    if protocol_version is None or not isinstance(protocol_version, str):
        raise VersionDispatchError("Explicit protocol_version ('1.0' or '2.0') is required")
    if protocol_version != protocol_version.strip() or not protocol_version:
        raise VersionDispatchError("Malformed protocol_version: blank or padded whitespace")
    if protocol_version not in SUPPORTED_PROTOCOL_VERSIONS:
        raise VersionDispatchError(
            f"Unsupported protocol_version: {protocol_version!r}. "
            f"Supported versions: {sorted(SUPPORTED_PROTOCOL_VERSIONS)}"
        )
    return protocol_version


def select_v2_depth_class(component_count: int) -> int:
    """Select the smallest supported V2 Merkle depth class d in {5,7,10,12}."""
    if isinstance(component_count, bool) or not isinstance(component_count, int):
        raise VersionDispatchError("component_count must be an integer")
    if component_count < 1:
        raise VersionDispatchError("component_count must be >= 1")
    for depth in V2_SUPPORTED_DEPTHS:
        if component_count <= (1 << depth):
            return depth
    raise VersionDispatchError(
        f"component_count={component_count} exceeds maximum V2 capacity ({1 << V2_SUPPORTED_DEPTHS[-1]})"
    )


def select_v2_init_segment_id(depth_class: int) -> str:
    """Map an explicit V2 depth class in {5,7,10,12} to its canonical init segment_id."""
    if isinstance(depth_class, bool) or not isinstance(depth_class, int):
        raise VersionDispatchError("V2 depth_class must be an integer")
    if depth_class not in V2_SUPPORTED_DEPTHS:
        raise VersionDispatchError(
            f"Unsupported V2 depth_class: {depth_class!r}. Supported: {list(V2_SUPPORTED_DEPTHS)}"
        )
    return f"segment_init_v2_d{depth_class}"


def _load_v1_profile(project_root: Path) -> dict[str, Any]:
    profile_path = Path(
        os.environ.get(
            "CRYPTO_PROFILE_PATH",
            str(Path(__file__).resolve().parent / "profile.json"),
        )
    )
    if not profile_path.is_file():
        raise VersionDispatchError(f"Missing V1 profile configuration: {profile_path}")
    data = json.loads(profile_path.read_text(encoding="utf-8"))
    prod = data.get("profiles", {}).get("prod")
    if not isinstance(prod, dict) or not isinstance(prod.get("decomposed_artifacts"), dict):
        raise VersionDispatchError("V1 prod decomposed_artifacts configuration is missing or malformed")
    return prod


def _load_v2_manifest(project_root: Path) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    manifest_path = _assert_contained_within(
        project_root / "V2_CIRCUITS" / "v2_manifest.json",
        project_root / "V2_CIRCUITS",
    )
    if not manifest_path.is_file():
        raise VersionDispatchError("Missing V2 artifact manifest: V2_CIRCUITS/v2_manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    try:
        validate_v2_artifact_manifest(manifest)
    except ValueError as exc:
        raise VersionDispatchError(f"Invalid V2 artifact manifest: {exc}") from exc

    artifacts_by_id: dict[str, dict[str, Any]] = {}
    for entry in manifest["artifacts"]:
        seg_id = entry.get("segment_id")
        if seg_id not in _ALL_V2_SEGMENTS:
            raise VersionDispatchError(f"Unknown V2 segment_id in manifest: {seg_id!r}")
        if seg_id in artifacts_by_id:
            raise VersionDispatchError(f"Duplicate V2 segment_id in manifest: {seg_id!r}")
        artifacts_by_id[seg_id] = entry
    return manifest, artifacts_by_id


def resolve_circuit_spec(
    *,
    protocol_version: str | None,
    segment_role: str,
    depth_class: int | None = None,
    segment_id: str | None = None,
    public_input_schema_version: str | None = None,
    override_path: str | None = None,
    project_root: Path | None = None,
    verify_hashes: bool = False,
) -> DispatchedCircuitSpec:
    """
    Resolve a trusted, immutable DispatchedCircuitSpec strictly from explicit version metadata.
    Never defaults to V1, never falls back between V1 and V2, and rejects untrusted paths.
    """
    if override_path is not None:
        raise UntrustedArtifactPathError(
            "Client-supplied artifact paths are forbidden; artifacts resolve strictly from trusted registries"
        )

    version = validate_protocol_version(protocol_version)

    if segment_role not in SUPPORTED_SEGMENT_ROLES:
        raise VersionDispatchError(
            f"Unsupported segment_role: {segment_role!r}. Expected one of {sorted(SUPPORTED_SEGMENT_ROLES)}"
        )

    expected_schema = EXPECTED_SCHEMA_BY_PROTOCOL[version]
    if public_input_schema_version is not None and public_input_schema_version != expected_schema:
        raise CrossVersionError(
            f"public_input_schema_version {public_input_schema_version!r} does not match "
            f"protocol_version {version!r} (expected {expected_schema!r})"
        )

    root = Path(project_root) if project_root is not None else _default_project_root()

    if version == V1_PROTOCOL_VERSION:
        if segment_id is not None and segment_id in _ALL_V2_SEGMENTS:
            raise CrossVersionError(
                f"V2 circuit {segment_id!r} cannot be dispatched under protocol_version '1.0'"
            )
        expected_seg_id = f"segment_{segment_role}_32"
        if segment_id is not None and segment_id != expected_seg_id:
            raise VersionDispatchError(
                f"segment_id {segment_id!r} does not match V1 role {segment_role!r} (expected {expected_seg_id!r})"
            )
        topo = V1_SEGMENT_TOPOLOGY[expected_seg_id]
        if segment_role == "init" and depth_class not in (None, 10):
            raise VersionDispatchError(
                f"V1 segment_init_32 only supports fixed depth_class=10, got {depth_class!r}"
            )
        if segment_role != "init" and depth_class is not None:
            raise VersionDispatchError(
                f"V1 role {segment_role!r} does not accept depth_class={depth_class!r}"
            )
        v1_profile = _load_v1_profile(root)
        seg_cfg = v1_profile["decomposed_artifacts"].get(expected_seg_id)
        if not isinstance(seg_cfg, dict):
            raise VersionDispatchError(f"Missing V1 artifact config for {expected_seg_id}")
        trusted_root = root / "MASTER_SEGMENT_32"
        acir_path = _assert_contained_within(
            trusted_root / expected_seg_id / "target" / f"{expected_seg_id}.json",
            trusted_root,
        )
        vk_path = _assert_contained_within(
            trusted_root / expected_seg_id / "target" / "vk",
            trusted_root,
        )
        acir_sha = seg_cfg["circuit_artifact_hash"]
        vk_sha = seg_cfg["vk_hash"]
        if verify_hashes:
            if not acir_path.is_file() or _sha256_file(acir_path) != acir_sha:
                raise VersionDispatchError(f"V1 ACIR hash verification failed for {expected_seg_id}")
            if not vk_path.is_file() or _sha256_file(vk_path) != vk_sha:
                raise VersionDispatchError(f"V1 VK hash verification failed for {expected_seg_id}")
        return DispatchedCircuitSpec(
            protocol_version=V1_PROTOCOL_VERSION,
            circuit_family=V1_CIRCUIT_FAMILY,
            public_input_schema_version=V1_PUBLIC_INPUT_SCHEMA_VERSION,
            segment_role=segment_role,
            segment_id=expected_seg_id,
            depth_class=topo["depth_class"],
            num_public_inputs=topo["num_public_inputs"],
            expected_proof_bytes=topo["expected_proof_bytes"],
            acir_path=str(acir_path),
            vk_path=str(vk_path),
            acir_sha256=acir_sha,
            vk_sha256=vk_sha,
            manifest_digest=None,
            crypto_profile="prod",
        )

    # Protocol "2.0"
    if segment_id is not None and segment_id in _ALL_V1_SEGMENTS:
        raise CrossVersionError(
            f"V1 circuit {segment_id!r} cannot be dispatched under protocol_version '2.0'"
        )
    if segment_role == "init":
        if depth_class is None:
            raise VersionDispatchError("V2 init segment requires an explicit depth_class in [5, 7, 10, 12]")
        expected_seg_id = select_v2_init_segment_id(depth_class)
    else:
        if depth_class is not None:
            raise VersionDispatchError(
                f"V2 role {segment_role!r} does not accept depth_class={depth_class!r}"
            )
        expected_seg_id = f"segment_{segment_role}_v2"

    if segment_id is not None and segment_id != expected_seg_id:
        raise VersionDispatchError(
            f"segment_id {segment_id!r} does not match V2 role={segment_role!r}, depth_class={depth_class!r} "
            f"(expected {expected_seg_id!r})"
        )

    topo = V2_SEGMENT_TOPOLOGY[expected_seg_id]
    manifest, artifacts_by_id = _load_v2_manifest(root)
    entry = artifacts_by_id.get(expected_seg_id)
    if entry is None:
        raise VersionDispatchError(f"V2 manifest is missing entry for {expected_seg_id}")
    if entry.get("artifact_status") != "compiled_verified":
        raise VersionDispatchError(
            f"V2 artifact {expected_seg_id} is not compiled_verified (status={entry.get('artifact_status')!r})"
        )
    if entry.get("expected_proof_bytes") != topo["expected_proof_bytes"]:
        raise VersionDispatchError(
            f"V2 manifest expected_proof_bytes mismatch for {expected_seg_id}"
        )
    if entry.get("supported_depth") != topo["depth_class"]:
        raise VersionDispatchError(
            f"V2 manifest supported_depth mismatch for {expected_seg_id}"
        )

    trusted_root = root / "V2_CIRCUITS"
    acir_path = _assert_contained_within(
        trusted_root / expected_seg_id / "target" / f"{expected_seg_id}.json",
        trusted_root,
    )
    vk_path = _assert_contained_within(
        trusted_root / expected_seg_id / "target" / "vk",
        trusted_root,
    )
    acir_sha = entry["compiled_artifact_sha256"]
    vk_sha = entry["vk_sha256"]
    if verify_hashes:
        if not acir_path.is_file() or _sha256_file(acir_path) != acir_sha:
            raise VersionDispatchError(f"V2 ACIR hash verification failed for {expected_seg_id}")
        if not vk_path.is_file() or _sha256_file(vk_path) != vk_sha:
            raise VersionDispatchError(f"V2 VK hash verification failed for {expected_seg_id}")

    return DispatchedCircuitSpec(
        protocol_version=V2_PROTOCOL_VERSION,
        circuit_family=V2_CIRCUIT_FAMILY,
        public_input_schema_version=V2_PUBLIC_INPUT_SCHEMA_VERSION,
        segment_role=segment_role,
        segment_id=expected_seg_id,
        depth_class=topo["depth_class"],
        num_public_inputs=topo["num_public_inputs"],
        expected_proof_bytes=topo["expected_proof_bytes"],
        acir_path=str(acir_path),
        vk_path=str(vk_path),
        acir_sha256=acir_sha,
        vk_sha256=vk_sha,
        manifest_digest=manifest["manifest_digest"],
        crypto_profile=manifest["crypto_profile"],
    )


def validate_proof_for_spec(
    spec: DispatchedCircuitSpec,
    proof_bytes: bytes,
    *,
    proof_protocol_version: str | None = None,
    vk_protocol_version: str | None = None,
    vk_sha256: str | None = None,
    public_input_schema_version: str | None = None,
) -> None:
    """Enforce strict version, VK, schema, and proof-byte compatibility before verification."""
    if not isinstance(proof_bytes, (bytes, bytearray)) or len(proof_bytes) == 0:
        raise VersionDispatchError("Proof bytes must be non-empty")
    if bytes(proof_bytes).startswith(b"\x1f\x8b"):
        raise VersionDispatchError("Proof is a gzip witness, not a serialized proof")
    if proof_protocol_version is not None and proof_protocol_version != spec.protocol_version:
        raise CrossVersionError(
            f"Proof protocol_version {proof_protocol_version!r} cannot be used with "
            f"dispatched protocol_version {spec.protocol_version!r}"
        )
    if vk_protocol_version is not None and vk_protocol_version != spec.protocol_version:
        raise CrossVersionError(
            f"VK protocol_version {vk_protocol_version!r} cannot verify a "
            f"protocol_version {spec.protocol_version!r} proof"
        )
    if vk_sha256 is not None and vk_sha256 != spec.vk_sha256:
        raise CrossVersionError(
            f"VK SHA-256 mismatch for {spec.segment_id}: provided VK does not match trusted registry"
        )
    if (
        public_input_schema_version is not None
        and public_input_schema_version != spec.public_input_schema_version
    ):
        raise CrossVersionError(
            f"public_input_schema_version {public_input_schema_version!r} does not match "
            f"{spec.segment_id} schema {spec.public_input_schema_version!r}"
        )
    if len(proof_bytes) != spec.expected_proof_bytes:
        raise VersionDispatchError(
            f"Proof size mismatch for {spec.segment_id} (protocol {spec.protocol_version}): "
            f"expected {spec.expected_proof_bytes} bytes, got {len(proof_bytes)}"
        )


def dispatch_prove(
    spec: DispatchedCircuitSpec,
    handlers: Mapping[str, Callable[..., T]],
    *args: Any,
    **kwargs: Any,
) -> T:
    """
    Dispatch proving strictly to the handler registered for spec.protocol_version.
    Never falls back to the other version if the selected handler fails.
    """
    version = validate_protocol_version(spec.protocol_version)
    handler = handlers.get(version)
    if handler is None:
        raise VersionDispatchError(f"No prover handler registered for protocol_version {version!r}")
    return handler(spec, *args, **kwargs)


def dispatch_verify(
    spec: DispatchedCircuitSpec,
    handlers: Mapping[str, Callable[..., T]],
    proof_bytes: bytes,
    *args: Any,
    proof_protocol_version: str | None = None,
    vk_protocol_version: str | None = None,
    vk_sha256: str | None = None,
    public_input_schema_version: str | None = None,
    **kwargs: Any,
) -> T:
    """
    Validate proof/VK/schema compatibility and dispatch verification strictly to
    the handler registered for spec.protocol_version. Never falls back on failure.
    """
    version = validate_protocol_version(spec.protocol_version)
    validate_proof_for_spec(
        spec,
        proof_bytes,
        proof_protocol_version=proof_protocol_version,
        vk_protocol_version=vk_protocol_version,
        vk_sha256=vk_sha256,
        public_input_schema_version=public_input_schema_version,
    )
    handler = handlers.get(version)
    if handler is None:
        raise VersionDispatchError(f"No verifier handler registered for protocol_version {version!r}")
    return handler(spec, proof_bytes, *args, **kwargs)
