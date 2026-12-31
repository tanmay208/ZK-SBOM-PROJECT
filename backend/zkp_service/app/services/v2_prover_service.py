"""
Real V2 Runtime Prover Service (Phase 5C / MP71).

Integrates explicit protocol_version="2.0" execution into the ZKP worker via
version_dispatch.py using:
  - Accepted V2_CIRCUITS/ ACIR + VK artifacts verified against v2_manifest.json
  - Real Python V2 cryptographic commitments (shared.crypto.v2_commitments)
  - Real Noir 0.32.0 witness generation (nargo execute)
  - Real native Linux Barretenberg 0.46.1 proving & verification (bb prove / bb verify)
  - Strictly fail-closed validation with ZERO fallback to V1.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid as _uuid_mod
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import UUID

from sqlalchemy.orm import Session

from shared.crypto.poseidon_bn254 import poseidon_hash
from shared.crypto.v2_commitments import (
    CIRCUIT_VERSION_TAG_V2,
    compute_policy_commitment_v2,
    compute_sbom_leaf_v2,
    compute_vuln_leaf_v2,
    compute_vuln_set_commitment_v2,
    ecosystem_to_bit,
    uuid_or_id_to_field_248,
)
from shared.crypto.version_dispatch import (
    CrossVersionError,
    DispatchedCircuitSpec,
    V2_PROTOCOL_VERSION,
    V2_PUBLIC_INPUT_SCHEMA_VERSION,
    V2_SUPPORTED_DEPTHS,
    VersionDispatchError,
    resolve_circuit_spec,
    validate_proof_for_spec,
)
from zkp_service.app.models.zkp_models import ProofJob

logger = logging.getLogger(__name__)

DEFAULT_DOCKER_IMAGE = "mainproject-zkp-service"
DEFAULT_HOST_CRS = Path(r"C:\Users\tanma\.bb-crs")
DEFAULT_CONTAINER_CRS = Path(r"E:\Project_Audit_Reports\Master_Prompt_65B\crs_container")
V2_CHUNK_WORKERS_DEFAULT = 1
V2_CHUNK_WORKERS_MAX = 8


def get_v2_chunk_worker_count(explicit: int | None = None) -> int:
    """
    Return bounded V2 chunk-worker concurrency.

    Defaults to ``1`` (safe for single-worker ~4 GiB RAM laptop deployments) and
    clamps explicit/env values to ``[1, 8]``. Reads ``V2_CHUNK_WORKERS`` (distinct
    from V1's ``ZKP_CHUNK_WORKERS`` so V1 defaults never accidentally OOM V2).
    """
    if explicit is not None:
        if isinstance(explicit, bool) or not isinstance(explicit, int) or explicit < 1:
            raise VersionDispatchError(f"Invalid V2 max_workers: {explicit!r}")
        return min(explicit, V2_CHUNK_WORKERS_MAX)
    raw = os.environ.get("V2_CHUNK_WORKERS", str(V2_CHUNK_WORKERS_DEFAULT)).strip()
    try:
        val = int(raw)
    except ValueError:
        val = V2_CHUNK_WORKERS_DEFAULT
    return max(1, min(val, V2_CHUNK_WORKERS_MAX))


@dataclass(frozen=True)
class ChunkClaimLease:
    """Represents one exclusive, fenced lease on a V2 chunk."""
    job_id: UUID
    chunk_index: int
    owner_id: str
    lease_token: int
    attempt: int
    acquired_at_mono: float
    expires_at_mono: float


class ChunkLeaseConflictError(VersionDispatchError):
    """Raised on duplicate active claims, stale fencing tokens, or completed-chunk overwrites."""


class ChunkClaimCoordinator:
    """
    Manages exclusive, lease-fenced chunk ownership across concurrent threads
    (and optionally across processes via Redis ``SET key val NX PX ttl_ms``).

    Chunk lifecycle states:
      pending -> claimed -> proving -> completed
      proving/claimed -> failed -> retryable | permanently_failed
      claimed/proving (TTL elapsed) -> expired_lease -> reclaimable with higher lease_token
      claimed/proving (shutdown) -> interrupted
      duplicate claim/delivery -> duplicate_delivery (rejected, never overwrites)
    """

    def __init__(
        self,
        *,
        lease_seconds: float = 1800.0,
        clock: Callable[[], float] = time.monotonic,
        redis_client: Any | None = None,
        redis_key_prefix: str = "zkp:v2_chunk_lease",
    ) -> None:
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        self._lease_seconds = float(lease_seconds)
        self._clock = clock
        self._redis = redis_client
        self._redis_prefix = redis_key_prefix
        self._lock = threading.Lock()
        self._states: dict[tuple[UUID, int], str] = {}
        self._attempts: dict[tuple[UUID, int], int] = {}
        self._leases: dict[tuple[UUID, int], ChunkClaimLease] = {}
        self._token_seq: int = 0

    def _redis_key(self, job_id: UUID, chunk_index: int) -> str:
        return f"{self._redis_prefix}:{job_id}:{chunk_index}"

    def _redis_release_if_owner(self, key: str, expected_val: str) -> None:
        if self._redis is None:
            return
        lua = (
            "if redis.call('GET', KEYS[1]) == ARGV[1] "
            "then return redis.call('DEL', KEYS[1]) else return 0 end"
        )
        try:
            self._redis.eval(lua, 1, key, expected_val)
        except Exception as exc:
            logger.warning("Failed to release Redis chunk lease %s: %s", key, type(exc).__name__)

    def get_state(self, job_id: UUID, chunk_index: int) -> str:
        with self._lock:
            return self._states.get((job_id, chunk_index), "pending")

    def mark_completed_existing(self, job_id: UUID, chunk_index: int) -> None:
        with self._lock:
            self._states[(job_id, chunk_index)] = "completed"
            self._leases.pop((job_id, chunk_index), None)

    def try_claim(
        self,
        job_id: UUID,
        chunk_index: int,
        owner_id: str,
        *,
        max_retries: int = 0,
    ) -> ChunkClaimLease | None:
        """
        Attempt to acquire an exclusive fenced lease for ``(job_id, chunk_index)``.
        Returns ``None`` if already completed, permanently failed, or actively leased.
        Safely reclaims expired leases with a strictly higher ``lease_token``.
        """
        key = (job_id, chunk_index)
        now = self._clock()
        with self._lock:
            state = self._states.get(key, "pending")
            if state == "completed":
                return None
            if state == "permanently_failed":
                return None

            existing_lease = self._leases.get(key)
            if existing_lease is not None:
                if now < existing_lease.expires_at_mono:
                    # Active lease held by another worker (duplicate delivery)
                    return None
                # Expired lease -> transition explicitly and allow fenced reclaim
                self._states[key] = "expired_lease"
                self._leases.pop(key, None)

            prev_attempts = self._attempts.get(key, 0)
            if state == "failed" and prev_attempts > max_retries:
                self._states[key] = "permanently_failed"
                return None

            next_attempt = prev_attempts + 1
            self._token_seq += 1
            token = self._token_seq
            lease = ChunkClaimLease(
                job_id=job_id,
                chunk_index=chunk_index,
                owner_id=owner_id,
                lease_token=token,
                attempt=next_attempt,
                acquired_at_mono=now,
                expires_at_mono=now + self._lease_seconds,
            )

            if self._redis is not None:
                rkey = self._redis_key(job_id, chunk_index)
                rval = f"{owner_id}:{token}"
                ttl_ms = max(1, int(self._lease_seconds * 1000))
                acquired = self._redis.set(rkey, rval, nx=True, px=ttl_ms)
                if not acquired:
                    return None

            self._attempts[key] = next_attempt
            self._leases[key] = lease
            self._states[key] = "claimed"
            return lease

    def mark_proving(self, lease: ChunkClaimLease) -> None:
        key = (lease.job_id, lease.chunk_index)
        now = self._clock()
        with self._lock:
            cur = self._leases.get(key)
            if cur is None or cur.lease_token != lease.lease_token or cur.owner_id != lease.owner_id:
                raise ChunkLeaseConflictError(f"Stale or missing lease for chunk {lease.chunk_index}")
            if now >= cur.expires_at_mono:
                self._states[key] = "expired_lease"
                self._leases.pop(key, None)
                raise ChunkLeaseConflictError(f"Expired lease for chunk {lease.chunk_index}")
            self._states[key] = "proving"

    def validate_lease_for_commit(self, lease: ChunkClaimLease) -> None:
        """Fail closed if chunk is already completed or lease was reclaimed/expired."""
        key = (lease.job_id, lease.chunk_index)
        now = self._clock()
        with self._lock:
            if self._states.get(key) == "completed":
                raise ChunkLeaseConflictError(
                    f"Duplicate completion rejected: chunk {lease.chunk_index} is already completed"
                )
            cur = self._leases.get(key)
            if cur is None or cur.lease_token != lease.lease_token or cur.owner_id != lease.owner_id:
                raise ChunkLeaseConflictError(
                    f"Stale worker lease rejected for chunk {lease.chunk_index} (token={lease.lease_token})"
                )
            if now >= cur.expires_at_mono:
                self._states[key] = "expired_lease"
                self._leases.pop(key, None)
                raise ChunkLeaseConflictError(
                    f"Expired lease rejected at commit for chunk {lease.chunk_index}"
                )

    def complete(self, lease: ChunkClaimLease) -> None:
        key = (lease.job_id, lease.chunk_index)
        with self._lock:
            if self._states.get(key) == "completed":
                raise ChunkLeaseConflictError(
                    f"Chunk {lease.chunk_index} already completed; refusing overwrite"
                )
            cur = self._leases.get(key)
            if cur is None or cur.lease_token != lease.lease_token or cur.owner_id != lease.owner_id:
                raise ChunkLeaseConflictError(
                    f"Stale lease cannot complete chunk {lease.chunk_index}"
                )
            self._states[key] = "completed"
            self._leases.pop(key, None)
        self._redis_release_if_owner(
            self._redis_key(lease.job_id, lease.chunk_index),
            f"{lease.owner_id}:{lease.lease_token}",
        )

    def fail(
        self,
        lease: ChunkClaimLease,
        *,
        max_retries: int = 0,
        interrupted: bool = False,
    ) -> str:
        """Mark lease failed/retryable/permanently_failed/interrupted; returns new state."""
        key = (lease.job_id, lease.chunk_index)
        with self._lock:
            if self._states.get(key) == "completed":
                return "completed"
            cur = self._leases.get(key)
            if cur is None or cur.lease_token != lease.lease_token:
                return self._states.get(key, "expired_lease")
            self._leases.pop(key, None)
            if interrupted:
                new_state = "interrupted"
            elif lease.attempt <= max_retries:
                new_state = "retryable"
            else:
                new_state = "permanently_failed"
            self._states[key] = new_state
        self._redis_release_if_owner(
            self._redis_key(lease.job_id, lease.chunk_index),
            f"{lease.owner_id}:{lease.lease_token}",
        )
        return new_state


@dataclass
class V2OrchestrationMetrics:
    """Measured telemetry for one V2 multi-segment orchestration run."""
    job_id: str
    worker_count: int
    total_chunks: int
    chunks_completed: int = 0
    chunks_reused: int = 0
    chunks_retried: int = 0
    duplicate_claims_rejected: int = 0
    peak_in_flight: int = 0
    queue_wait_ms: float = 0.0
    chunk_wall_ms: float = 0.0
    persistence_ms: float = 0.0
    aggregation_ms: float = 0.0
    total_ms: float = 0.0
    chunk_durations_ms: dict[int, float] = field(default_factory=dict)
    completion_order: list[int] = field(default_factory=list)


@dataclass(frozen=True)
class V2ProofResult:
    segment_id: str
    protocol_version: str
    depth_class: int | None
    proof_bytes: bytes
    proof_sha256: str
    proof_size_bytes: int
    witness_size_bytes: int
    acir_sha256: str
    vk_sha256: str
    manifest_digest: str
    verified: bool
    elapsed_seconds: float
    proof_path: str | None = None


def _hash_32(elements: list[int]) -> int:
    if len(elements) != 32:
        raise ValueError(f"Expected 32 elements, got {len(elements)}")
    cur = elements[0]
    for el in elements[1:]:
        cur = poseidon_hash([cur, el])
    return cur


def _verify_smt_segment(key: int, start_level: int, hash_in: int, path_segment: list[int]) -> int:
    cur = hash_in
    for i in range(32):
        is_right = (key >> (start_level + i)) & 1
        left, right = (cur, path_segment[i]) if is_right == 0 else (path_segment[i], cur)
        cur = poseidon_hash([left, right])
    return cur


def _build_sparse_merkle_paths(leaves_by_idx: dict[int, int], depth: int) -> tuple[int, list[list[int]]]:
    zeros = [0]
    for _ in range(depth):
        zeros.append(poseidon_hash([zeros[-1], zeros[-1]]))
    cache: dict[tuple[int, int], int] = {}

    def get_node(level: int, idx: int) -> int:
        if level == 0:
            return leaves_by_idx.get(idx, 0)
        key = (level, idx)
        if key in cache:
            return cache[key]
        start, end = idx << level, (idx + 1) << level
        if not any(start <= li < end for li in leaves_by_idx):
            val = zeros[level]
        else:
            val = poseidon_hash([get_node(level - 1, idx * 2), get_node(level - 1, idx * 2 + 1)])
        cache[key] = val
        return val

    root = get_node(depth, 0)
    paths: list[list[int]] = []
    for i in range(32):
        p: list[int] = []
        idx = i
        for level in range(depth):
            p.append(get_node(level, idx ^ 1))
            idx >>= 1
        paths.append(p)
    return root, paths


def _fmt_field(v: int) -> str:
    return f'"{hex(v)}"'


def _fmt_field_array(arr: list[int]) -> str:
    return "[" + ", ".join(_fmt_field(x) for x in arr) + "]"


def _fmt_u32_array(arr: list[int]) -> str:
    return "[" + ", ".join(str(x) for x in arr) + "]"


def _fmt_field_2d(matrix: list[list[int]]) -> str:
    return "[\n" + ",\n".join("    " + _fmt_field_array(row) for row in matrix) + "\n]"


def build_v2_init_prover_toml(
    depth_class: int,
    *,
    policy_id_label: str = "mp71-runtime-policy-v2",
    policy_revision: int = 1,
    policy_max_cvss: int = 70,
    policy_min_coverage_pct: int = 80,
    policy_allow_unscored: int = 1,
    policy_ecosystem_mask: int = 31,
) -> tuple[str, dict[str, Any]]:
    """Build deterministic constraint-valid V2 init Prover.toml using real Poseidon V2 helpers."""
    if depth_class not in V2_SUPPORTED_DEPTHS:
        raise VersionDispatchError(f"Unsupported V2 depth_class: {depth_class!r}")

    comp0 = uuid_or_id_to_field_248("pkg:npm/lodash@4.17.21")
    comp1 = uuid_or_id_to_field_248("pkg:pypi/requests@2.31.0")
    eco0, eco1 = ecosystem_to_bit("npm"), ecosystem_to_bit("pypi")
    vset0 = compute_vuln_set_commitment_v2(["CVE-2024-0001"])

    components = [comp0, comp1] + [0] * 30
    scores = [50, 0] + [0] * 30
    presence = [1, 0] + [0] * 30
    unscored_flags = [0] * 32
    eco_bits = [eco0, eco1] + [0] * 30
    vuln_set_commits = [vset0, 0] + [0] * 30
    path_segments = [[0] * 32 for _ in range(32)]

    policy_id_field = uuid_or_id_to_field_248(policy_id_label)
    policy_commitment_v2 = compute_policy_commitment_v2(
        policy_id_field=policy_id_field,
        revision=policy_revision,
        max_cvss_int=policy_max_cvss,
        min_coverage_pct=policy_min_coverage_pct,
        allow_unscored=bool(policy_allow_unscored),
        ecosystem_mask=policy_ecosystem_mask,
    )

    leaves = {
        0: compute_sbom_leaf_v2(comp0, eco0, is_active=True),
        1: compute_sbom_leaf_v2(comp1, eco1, is_active=True),
    }
    vuln_leaves = [compute_vuln_leaf_v2(comp0, 50, 0, eco0, vset0, presence=1)] + [0] * 31
    hash_out = [_verify_smt_segment(components[i], 0, vuln_leaves[i], path_segments[i]) for i in range(32)]

    global_sbom_root, merkle_paths = _build_sparse_merkle_paths(leaves, depth_class)
    components_commit = _hash_32(components)
    hash_out_commit = _hash_32(hash_out)

    lines = [
        f"global_sbom_root = {_fmt_field(global_sbom_root)}",
        f"policy_commitment_v2 = {_fmt_field(policy_commitment_v2)}",
        "chunk_index = 0",
        "active_component_count = 2",
        f"depth_class = {depth_class}",
        f"circuit_version_tag = {_fmt_field(CIRCUIT_VERSION_TAG_V2)}",
        f"components_commit = {_fmt_field(components_commit)}",
        f"hash_out_commit = {_fmt_field(hash_out_commit)}",
        f"components = {_fmt_field_array(components)}",
        f"scores = {_fmt_u32_array(scores)}",
        f"presence = {_fmt_u32_array(presence)}",
        f"unscored_flags = {_fmt_u32_array(unscored_flags)}",
        f"eco_bits = {_fmt_u32_array(eco_bits)}",
        f"vuln_set_commits = {_fmt_field_array(vuln_set_commits)}",
        f"path_segments = {_fmt_field_2d(path_segments)}",
        f"merkle_paths = {_fmt_field_2d(merkle_paths)}",
        f"policy_id_field = {_fmt_field(policy_id_field)}",
        f"policy_revision = {policy_revision}",
        f"policy_max_cvss = {policy_max_cvss}",
        f"policy_min_coverage_pct = {policy_min_coverage_pct}",
        f"policy_allow_unscored = {policy_allow_unscored}",
        f"policy_ecosystem_mask = {policy_ecosystem_mask}",
    ]
    public_inputs = {
        "global_sbom_root": hex(global_sbom_root),
        "policy_commitment_v2": hex(policy_commitment_v2),
        "chunk_index": 0,
        "active_component_count": 2,
        "depth_class": depth_class,
        "circuit_version_tag": hex(CIRCUIT_VERSION_TAG_V2),
        "components_commit": hex(components_commit),
        "hash_out_commit": hex(hash_out_commit),
    }
    return "\n".join(lines) + "\n", public_inputs


DEFAULT_NARGO_BIN = "/opt/nargo/bin/nargo"
DEFAULT_BB_BIN = "/opt/bb/bb"


def resolve_v2_toolchain_paths() -> tuple[Path, Path, Path]:
    """Resolve non-root V2 toolchain binaries and circuit root, failing closed if invalid."""
    nargo_bin = Path(os.environ.get("V2_NARGO_BIN", DEFAULT_NARGO_BIN))
    bb_bin = Path(os.environ.get("V2_BB_BIN", DEFAULT_BB_BIN))
    project_root = Path(__file__).resolve().parents[4]
    v2_circuits_dir = Path(os.environ.get("V2_CIRCUITS_DIR", str(project_root / "V2_CIRCUITS")))
    if not nargo_bin.is_file() or not os.access(nargo_bin, os.X_OK):
        raise VersionDispatchError(f"V2 nargo binary missing or not executable: {nargo_bin}")
    if not bb_bin.is_file() or not os.access(bb_bin, os.X_OK):
        raise VersionDispatchError(f"V2 bb binary missing or not executable: {bb_bin}")
    if not v2_circuits_dir.is_dir():
        raise VersionDispatchError(f"V2 circuits directory missing: {v2_circuits_dir}")
    return nargo_bin, bb_bin, v2_circuits_dir


def select_v2_crs_dir(spec: DispatchedCircuitSpec) -> Path:
    """Select the pre-populated read-only CRS directory matching circuit gate count."""
    if spec.segment_role == "init":
        return Path(os.environ.get("V2_INIT_CRS_DIR", str(DEFAULT_CONTAINER_CRS)))
    return Path(os.environ.get("V2_SEGMENT_CRS_DIR", str(DEFAULT_HOST_CRS)))


def execute_v2_segment_proof_local(
    spec: DispatchedCircuitSpec,
    prover_toml: str,
    *,
    output_dir: Path | None = None,
    proof_filename: str | None = None,
    allow_overwrite: bool = True,
    crs_dir: Path | None = None,
    timeout_seconds: int = 900,
) -> V2ProofResult:
    """
    Execute real V2 witness generation (nargo execute), proof generation (bb prove),
    and cryptographic verification (bb verify) directly inside the non-root worker
    container using /opt/nargo/bin/nargo, /opt/bb/bb, read-only V2_CIRCUITS/, and
    read-only CRS mounts. Never writes into read-only mounts and never uses root paths
    or nested Docker execution.
    """
    if spec.protocol_version != V2_PROTOCOL_VERSION:
        raise CrossVersionError(
            f"V2ProverService refuses non-V2 protocol_version {spec.protocol_version!r}"
        )

    verified_spec = resolve_circuit_spec(
        protocol_version=V2_PROTOCOL_VERSION,
        segment_role=spec.segment_role,
        depth_class=spec.depth_class,
        segment_id=spec.segment_id,
        public_input_schema_version="v2",
        verify_hashes=True,
    )

    nargo_bin, bb_bin, v2_circuits_dir = resolve_v2_toolchain_paths()
    resolved_crs = crs_dir if crs_dir is not None else select_v2_crs_dir(verified_spec)
    if not (resolved_crs / "bn254_g1.dat").is_file() or not (resolved_crs / "bn254_g2.dat").is_file():
        raise VersionDispatchError(f"Missing CRS files (bn254_g1.dat/bn254_g2.dat) under {resolved_crs}")

    t0 = time.monotonic()
    scratch_dir = Path(tempfile.mkdtemp(prefix="zksbom_v2_local_"))
    persist_dir: Path | None = Path(output_dir) if output_dir is not None else None
    try:
        shared_dst = scratch_dir / "shared_v2"
        seg_dst = scratch_dir / verified_spec.segment_id
        shutil.copytree(v2_circuits_dir / "shared_v2", shared_dst)
        shutil.copytree(v2_circuits_dir / verified_spec.segment_id, seg_dst)
        (seg_dst / "Prover.toml").write_text(prover_toml, encoding="utf-8")

        # 1. Witness generation (nargo execute)
        w_proc = subprocess.run(
            [str(nargo_bin), "execute", verified_spec.segment_id],
            cwd=str(seg_dst),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        witness_path = seg_dst / "target" / f"{verified_spec.segment_id}.gz"
        if w_proc.returncode != 0 or not witness_path.is_file():
            raise VersionDispatchError(
                f"V2 witness generation failed for {verified_spec.segment_id} (rc={w_proc.returncode})"
            )

        # 2. Proof generation (bb prove)
        acir_path = v2_circuits_dir / verified_spec.segment_id / "target" / f"{verified_spec.segment_id}.json"
        vk_path = v2_circuits_dir / verified_spec.segment_id / "target" / "vk"
        scratch_proof = scratch_dir / f"{verified_spec.segment_id}.proof"
        p_proc = subprocess.run(
            [
                str(bb_bin), "prove", "-v",
                "-c", str(resolved_crs),
                "-b", str(acir_path),
                "-w", str(witness_path),
                "-o", str(scratch_proof),
            ],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        if p_proc.returncode != 0 or not scratch_proof.is_file():
            raise VersionDispatchError(
                f"V2 proof generation failed for {verified_spec.segment_id} (rc={p_proc.returncode})"
            )

        proof_bytes = scratch_proof.read_bytes()
        validate_proof_for_spec(
            verified_spec,
            proof_bytes,
            proof_protocol_version=V2_PROTOCOL_VERSION,
            vk_protocol_version=V2_PROTOCOL_VERSION,
            vk_sha256=verified_spec.vk_sha256,
            public_input_schema_version="v2",
        )

        # 3. Cryptographic verification (bb verify)
        v_proc = subprocess.run(
            [
                str(bb_bin), "verify", "-v",
                "-c", str(resolved_crs),
                "-k", str(vk_path),
                "-p", str(scratch_proof),
            ],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        combined_verify_out = (v_proc.stdout or "") + "\n" + (v_proc.stderr or "")
        if v_proc.returncode != 0 or "verified: 1" not in combined_verify_out:
            raise VersionDispatchError(
                f"V2 proof verification failed for {verified_spec.segment_id} (rc={v_proc.returncode})"
            )

        persisted_path: str | None = None
        if persist_dir is not None:
            persist_dir.mkdir(parents=True, exist_ok=True)
            target_name = proof_filename if proof_filename else f"{verified_spec.segment_id}.proof"
            if "/" in target_name or "\\" in target_name or ".." in target_name:
                raise VersionDispatchError(f"Unsafe proof_filename rejected: {target_name!r}")
            dst_proof = persist_dir / target_name
            if not allow_overwrite and dst_proof.exists():
                raise VersionDispatchError(f"Refusing to overwrite existing proof archive: {dst_proof.name}")
            tmp_proof = persist_dir / f".{target_name}.{os.getpid()}.{threading.get_ident()}.tmp"
            tmp_proof.write_bytes(proof_bytes)
            tmp_proof.replace(dst_proof)
            persisted_path = str(dst_proof)

        elapsed = time.monotonic() - t0
        return V2ProofResult(
            segment_id=verified_spec.segment_id,
            protocol_version=V2_PROTOCOL_VERSION,
            depth_class=verified_spec.depth_class,
            proof_bytes=proof_bytes,
            proof_sha256=hashlib.sha256(proof_bytes).hexdigest(),
            proof_size_bytes=len(proof_bytes),
            witness_size_bytes=witness_path.stat().st_size,
            acir_sha256=verified_spec.acir_sha256,
            vk_sha256=verified_spec.vk_sha256,
            manifest_digest=verified_spec.manifest_digest or "",
            verified=True,
            elapsed_seconds=elapsed,
            proof_path=persisted_path,
        )
    finally:
        shutil.rmtree(scratch_dir, ignore_errors=True)


def execute_v2_segment_proof_docker(
    spec: DispatchedCircuitSpec,
    prover_toml: str,
    *,
    output_dir: Path | None = None,
    crs_dir: Path | None = None,
    docker_image: str = DEFAULT_DOCKER_IMAGE,
    timeout_seconds: int = 900,
) -> V2ProofResult:
    """
    Execute real V2 witness generation (nargo execute), proof generation (bb prove),
    and cryptographic verification (bb verify) inside an isolated --network=none
    container using read-only V2_CIRCUITS/ and CRS mounts.
    """
    if spec.protocol_version != V2_PROTOCOL_VERSION:
        raise CrossVersionError(
            f"V2ProverService refuses non-V2 protocol_version {spec.protocol_version!r}"
        )

    # Re-verify ACIR & VK on disk before invoking toolchain
    verified_spec = resolve_circuit_spec(
        protocol_version=V2_PROTOCOL_VERSION,
        segment_role=spec.segment_role,
        depth_class=spec.depth_class,
        segment_id=spec.segment_id,
        public_input_schema_version="v2",
        verify_hashes=True,
    )

    project_root = Path(__file__).resolve().parents[4]
    v2_circuits_dir = project_root / "V2_CIRCUITS"
    resolved_crs = crs_dir if crs_dir is not None else select_v2_crs_dir(verified_spec)
    if not (resolved_crs / "bn254_g1.dat").is_file():
        raise VersionDispatchError(f"Missing CRS bn254_g1.dat under {resolved_crs}")

    t0 = time.monotonic()
    cleanup_tmp = output_dir is None
    work_dir = Path(tempfile.mkdtemp(prefix="zksbom_v2_")) if cleanup_tmp else Path(output_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    toml_path = work_dir / f"{verified_spec.segment_id}.toml"
    witness_path = work_dir / f"{verified_spec.segment_id}.gz"
    proof_path = work_dir / f"{verified_spec.segment_id}.proof"
    toml_path.write_text(prover_toml, encoding="utf-8")

    # 1. Witness generation (nargo execute in isolated /tmp/work inside container)
    wit_cmd = [
        "docker", "run", "--rm", "--network=none", "--cpus=2", "--memory=8g",
        "--entrypoint", "sh",
        "-v", f"{v2_circuits_dir}:/V2_CIRCUITS:ro",
        "-v", f"{work_dir}:/work",
        docker_image,
        "-c",
        (
            f"set -e; mkdir -p /tmp/work; "
            f"cp -a /V2_CIRCUITS/shared_v2 /tmp/work/shared_v2; "
            f"cp -a /V2_CIRCUITS/{verified_spec.segment_id} /tmp/work/{verified_spec.segment_id}; "
            f"cp /work/{verified_spec.segment_id}.toml /tmp/work/{verified_spec.segment_id}/Prover.toml; "
            f"cd /tmp/work/{verified_spec.segment_id}; "
            f"{os.environ.get('V2_NARGO_BIN', DEFAULT_NARGO_BIN)} execute {verified_spec.segment_id}; "
            f"cp target/{verified_spec.segment_id}.gz /work/{verified_spec.segment_id}.gz"
        ),
    ]
    w_proc = subprocess.run(wit_cmd, capture_output=True, text=True, timeout=timeout_seconds)
    if w_proc.returncode != 0 or not witness_path.is_file():
        raise VersionDispatchError(
            f"V2 witness generation failed for {verified_spec.segment_id} (rc={w_proc.returncode})"
        )

    # 2. Proof generation (bb prove)
    bb_bin = os.environ.get("V2_BB_BIN", DEFAULT_BB_BIN)
    prove_cmd = [
        "docker", "run", "--rm", "--network=none", "--cpus=2", "--memory=8g",
        "--entrypoint", bb_bin,
        "-v", f"{resolved_crs}:/opt/bb-crs:ro",
        "-v", f"{v2_circuits_dir}:/V2_CIRCUITS:ro",
        "-v", f"{work_dir}:/work",
        docker_image,
        "prove", "-v",
        "-c", "/opt/bb-crs",
        "-b", f"/V2_CIRCUITS/{verified_spec.segment_id}/target/{verified_spec.segment_id}.json",
        "-w", f"/work/{verified_spec.segment_id}.gz",
        "-o", f"/work/{verified_spec.segment_id}.proof",
    ]
    p_proc = subprocess.run(prove_cmd, capture_output=True, text=True, timeout=timeout_seconds)
    if p_proc.returncode != 0 or not proof_path.is_file():
        raise VersionDispatchError(
            f"V2 proof generation failed for {verified_spec.segment_id} (rc={p_proc.returncode})"
        )

    proof_bytes = proof_path.read_bytes()
    validate_proof_for_spec(
        verified_spec,
        proof_bytes,
        proof_protocol_version=V2_PROTOCOL_VERSION,
        vk_protocol_version=V2_PROTOCOL_VERSION,
        vk_sha256=verified_spec.vk_sha256,
        public_input_schema_version="v2",
    )

    # 3. Cryptographic verification (bb verify)
    verify_cmd = [
        "docker", "run", "--rm", "--network=none", "--cpus=2", "--memory=8g",
        "--entrypoint", bb_bin,
        "-v", f"{resolved_crs}:/opt/bb-crs:ro",
        "-v", f"{v2_circuits_dir}:/V2_CIRCUITS:ro",
        "-v", f"{work_dir}:/work:ro",
        docker_image,
        "verify", "-v",
        "-c", "/opt/bb-crs",
        "-k", f"/V2_CIRCUITS/{verified_spec.segment_id}/target/vk",
        "-p", f"/work/{verified_spec.segment_id}.proof",
    ]
    v_proc = subprocess.run(verify_cmd, capture_output=True, text=True, timeout=timeout_seconds)
    combined_verify_out = (v_proc.stdout or "") + "\n" + (v_proc.stderr or "")
    if v_proc.returncode != 0 or "verified: 1" not in combined_verify_out:
        raise VersionDispatchError(
            f"V2 proof verification failed for {verified_spec.segment_id} (rc={v_proc.returncode})"
        )

    elapsed = time.monotonic() - t0
    proof_sha256 = hashlib.sha256(proof_bytes).hexdigest()
    return V2ProofResult(
        segment_id=verified_spec.segment_id,
        protocol_version=V2_PROTOCOL_VERSION,
        depth_class=verified_spec.depth_class,
        proof_bytes=proof_bytes,
        proof_sha256=proof_sha256,
        proof_size_bytes=len(proof_bytes),
        witness_size_bytes=witness_path.stat().st_size,
        acir_sha256=verified_spec.acir_sha256,
        vk_sha256=verified_spec.vk_sha256,
        manifest_digest=verified_spec.manifest_digest or "",
        verified=True,
        elapsed_seconds=elapsed,
        proof_path=None if cleanup_tmp else str(proof_path),
    )


_HEX_64_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_TOML_FIELD_RE_CACHE: dict[str, re.Pattern[str]] = {}


def _normalize_commitment_hex(value: Any, field_name: str) -> str:
    """Validate and normalize a commitment field to lowercase 0x-prefixed 64-hex."""
    if not isinstance(value, str):
        raise VersionDispatchError(f"Missing or non-string authoritative commitment: {field_name}")
    normalized = value.strip().lower()
    if not _HEX_64_RE.match(normalized):
        raise VersionDispatchError(f"Malformed authoritative commitment format for {field_name}")
    return normalized


def _extract_toml_field_hex(toml_str: str, key: str) -> str | None:
    """Extract a quoted 0x-prefixed hex field literal from Prover.toml if present."""
    pat = _TOML_FIELD_RE_CACHE.get(key)
    if pat is None:
        pat = re.compile(rf'^\s*{re.escape(key)}\s*=\s*"([^"]+)"\s*$', re.MULTILINE)
        _TOML_FIELD_RE_CACHE[key] = pat
    m = pat.search(toml_str)
    return m.group(1).strip() if m else None


def _resolve_authoritative_commitments(session: Session, job: ProofJob) -> tuple[str, str, str]:
    """
    Resolve and strictly validate the three authoritative DB commitments bound to *job*:
      - sbom_root from sbom.sbom_uploads (job.sbom_upload_id)
      - vulnerability_db_root from frozen vulnerability.vulnerability_snapshots (job.snapshot_id)
      - policy_hash from active policy.security_policies (job.policy_id)

    Fail-closed: never substitutes zero/dummy values or untrusted client fields.
    """
    from policy_service.app.models.policy_models import SecurityPolicy
    from sbom_service.app.models.sbom_models import SBOMUpload
    from vulnerability_service.app.models.vulnerability_models import VulnerabilitySnapshot

    sbom = session.query(SBOMUpload).filter(SBOMUpload.id == job.sbom_upload_id).first()
    if sbom is None:
        raise VersionDispatchError(f"Authoritative SBOMUpload {job.sbom_upload_id} not found for ProofJob {job.id}")
    if job.user_id is not None and sbom.user_id is not None and str(sbom.user_id) != str(job.user_id):
        raise VersionDispatchError(f"Tenant ownership mismatch between ProofJob {job.id} and SBOMUpload {sbom.id}")
    sbom_root = _normalize_commitment_hex(getattr(sbom, "sbom_root", None), "sbom_root")

    snapshot = session.query(VulnerabilitySnapshot).filter(VulnerabilitySnapshot.id == job.snapshot_id).first()
    if snapshot is None:
        raise VersionDispatchError(
            f"Authoritative VulnerabilitySnapshot {job.snapshot_id} not found for ProofJob {job.id}"
        )
    if getattr(snapshot, "status", None) != "frozen":
        raise VersionDispatchError(
            f"VulnerabilitySnapshot {snapshot.id} is not frozen (status={getattr(snapshot, 'status', None)!r})"
        )
    vuln_root = _normalize_commitment_hex(
        getattr(snapshot, "authoritative_smt_root", None),
        "vulnerability_db_root",
    )

    policy = session.query(SecurityPolicy).filter(SecurityPolicy.id == job.policy_id).first()
    if policy is None:
        raise VersionDispatchError(f"Authoritative SecurityPolicy {job.policy_id} not found for ProofJob {job.id}")
    if getattr(policy, "is_active", 0) != 1:
        raise VersionDispatchError(f"SecurityPolicy {policy.id} is not active")
    policy_hash = _normalize_commitment_hex(getattr(policy, "policy_hash", None), "policy_hash")

    return sbom_root, vuln_root, policy_hash


class V2ProverService:
    """
    Worker-facing V2 proving service.
    Executes real V2 proving when an executor is supplied (or enabled via
    ZKP_V2_RUNTIME_ENABLED=1) and fails closed with ZERO fallback to V1 otherwise.
    Persists authoritative validated commitments (sbom_root, vulnerability_db_root,
    policy_hash) atomically with job completion (CLOSURE-DEF-04).
    """

    def __init__(
        self,
        session: Session,
        *,
        executor: Callable[[DispatchedCircuitSpec, str], V2ProofResult] | None = None,
    ) -> None:
        self._session = session
        self._executor = executor
        self.last_orchestration_metrics: V2OrchestrationMetrics | None = None

    def process_job(
        self,
        job_id: UUID,
        *,
        spec: DispatchedCircuitSpec,
        user_id: UUID | None = None,
        prover_toml: str | None = None,
    ) -> ProofJob:
        if spec.protocol_version != V2_PROTOCOL_VERSION:
            raise CrossVersionError(
                f"V2ProverService cannot process protocol_version {spec.protocol_version!r}"
            )
        if self._executor is None:
            if os.environ.get("ZKP_V2_RUNTIME_ENABLED") != "1":
                raise VersionDispatchError(
                    "V2 proving runtime is not enabled on this worker (set ZKP_V2_RUNTIME_ENABLED=1); "
                    "no fallback to V1"
                )
            mode = os.environ.get("V2_EXECUTOR_MODE", "").strip().lower()
            archive_root = os.environ.get("V2_ARCHIVE_DIR", "").strip()
            if mode == "local" or (
                not mode
                and Path(os.environ.get("V2_NARGO_BIN", DEFAULT_NARGO_BIN)).is_file()
                and Path(os.environ.get("V2_BB_BIN", DEFAULT_BB_BIN)).is_file()
            ):
                job_out = (Path(archive_root) / str(job_id)) if archive_root else None

                def _local_exec(s: DispatchedCircuitSpec, t: str) -> V2ProofResult:
                    return execute_v2_segment_proof_local(s, t, output_dir=job_out)

                executor: Callable[[DispatchedCircuitSpec, str], V2ProofResult] = _local_exec
            else:
                executor = execute_v2_segment_proof_docker
        else:
            executor = self._executor

        job = self._session.query(ProofJob).filter(ProofJob.id == job_id).one_or_none()
        if job is None:
            raise VersionDispatchError(f"ProofJob {job_id} not found")
        if user_id is not None and str(job.user_id) != str(user_id):
            raise VersionDispatchError(f"Tenant ownership mismatch for ProofJob {job_id}")
        if job.status in ("completed", "failed", "execution_blocked"):
            raise VersionDispatchError(
                f"ProofJob {job_id} is already in terminal state {job.status!r}"
            )

        # Resolve and validate authoritative DB commitments BEFORE executing proving
        sbom_root, vuln_root, policy_hash = _resolve_authoritative_commitments(self._session, job)

        if prover_toml is None:
            if spec.segment_role == "init" and spec.depth_class is not None:
                toml_str, _ = build_v2_init_prover_toml(spec.depth_class)
            else:
                raise VersionDispatchError(
                    f"Explicit prover_toml required for V2 segment {spec.segment_id}"
                )
        else:
            toml_str = prover_toml
            toml_sbom_root = _extract_toml_field_hex(toml_str, "global_sbom_root")
            if toml_sbom_root is not None:
                norm_toml_sbom = _normalize_commitment_hex(toml_sbom_root, "prover_toml.global_sbom_root")
                if int(norm_toml_sbom, 16) != int(sbom_root, 16):
                    raise VersionDispatchError(
                        "prover_toml global_sbom_root does not match authoritative SBOMUpload.sbom_root"
                    )
            toml_policy = _extract_toml_field_hex(toml_str, "policy_commitment_v2")
            if toml_policy is not None:
                _normalize_commitment_hex(toml_policy, "prover_toml.policy_commitment_v2")

        result = executor(spec, toml_str)
        if not result.verified:
            raise VersionDispatchError(f"V2 proof was not verified for {spec.segment_id}")
        validate_proof_for_spec(
            spec,
            result.proof_bytes,
            proof_protocol_version=result.protocol_version,
            vk_protocol_version=V2_PROTOCOL_VERSION,
            vk_sha256=result.vk_sha256,
            public_input_schema_version="v2",
        )

        # Atomically persist completion state AND all three authoritative commitments
        try:
            job.sbom_root = sbom_root
            job.vulnerability_db_root = vuln_root
            job.policy_hash = policy_hash
            job.proof_archive_hash = result.proof_sha256
            if result.proof_path:
                job.proof_artifact = result.proof_path
            job.completed_at = datetime.now(timezone.utc)
            job.status = "completed"
            self._session.commit()
        except Exception:
            self._session.rollback()
            raise
        return job

    def _validate_and_load_existing_segment(
        self,
        *,
        existing_seg: Any,
        seg_spec: DispatchedCircuitSpec,
        dst_path: Path,
        fname: str,
        comp_commit_hex: str,
        h_in_hex: str | None,
        h_out_hex: str,
        sbom_v2_hex: str,
        vuln_v2_hex: str,
        pol_v2_hex: str,
    ) -> tuple[int, str]:
        """Strictly validate a persisted completed segment proof on disk before reuse."""
        if not dst_path.is_file():
            raise VersionDispatchError(f"Persisted segment {fname} missing from archive during resume")
        reused_bytes = dst_path.read_bytes()
        reused_sha = hashlib.sha256(reused_bytes).hexdigest()
        if (
            reused_sha != existing_seg.proof_artifact_hash
            or existing_seg.components_commit != comp_commit_hex
            or existing_seg.hash_in_commit != h_in_hex
            or existing_seg.hash_out_commit != h_out_hex
            or existing_seg.global_sbom_root != sbom_v2_hex
            or existing_seg.vulnerability_db_root != vuln_v2_hex
            or existing_seg.policy_hash != pol_v2_hex
        ):
            raise VersionDispatchError(
                f"Existing segment {fname} failed integrity/binding verification on resume"
            )
        validate_proof_for_spec(
            seg_spec,
            reused_bytes,
            proof_protocol_version=V2_PROTOCOL_VERSION,
            vk_protocol_version=V2_PROTOCOL_VERSION,
            vk_sha256=seg_spec.vk_sha256,
            public_input_schema_version=V2_PUBLIC_INPUT_SCHEMA_VERSION,
        )
        return len(reused_bytes), reused_sha

    def _validate_chunk_plan(
        self,
        plan: Any,
        *,
        bundle: Any,
        project_root: Path | None,
    ) -> list[tuple[Any, str, DispatchedCircuitSpec]]:
        """Validate a single chunk's 8-segment witness chain, commitments, and manifest binding."""
        if len(plan.segments) != 8 or [s.segment_index for s in plan.segments] != list(range(8)):
            raise VersionDispatchError(f"Chunk {plan.chunk_index} must contain exact segments 0..7")
        for k in range(7):
            if plan.segments[k].hash_out_commit != plan.segments[k + 1].hash_in_commit:
                raise VersionDispatchError(f"Broken witness hash chain in chunk {plan.chunk_index} at segment {k}")
            if plan.segments[k].components_commit != plan.components_commit:
                raise VersionDispatchError(f"components_commit mismatch in chunk {plan.chunk_index} segment {k}")
        if plan.segments[7].components_commit != plan.components_commit:
            raise VersionDispatchError(f"components_commit mismatch in chunk {plan.chunk_index} segment 7")
        if plan.global_sbom_root != bundle.sbom_root_v2 or plan.vulnerability_db_root != bundle.vulnerability_smt_root_v2:
            raise VersionDispatchError(f"Cross-chunk root mismatch in chunk {plan.chunk_index}")

        resolved: list[tuple[Any, str, DispatchedCircuitSpec]] = []
        for seg_w in plan.segments:
            role = "init" if seg_w.segment_index == 0 else ("final" if seg_w.segment_index == 7 else "mid")
            depth_arg = bundle.depth_class if role == "init" else None
            seg_spec = resolve_circuit_spec(
                protocol_version=V2_PROTOCOL_VERSION,
                segment_role=role,
                depth_class=depth_arg,
                segment_id=seg_w.segment_id,
                public_input_schema_version=V2_PUBLIC_INPUT_SCHEMA_VERSION,
                project_root=project_root,
                verify_hashes=True,
            )
            if seg_spec.manifest_digest != bundle.manifest_digest:
                raise VersionDispatchError("Dispatched V2 manifest_digest does not match bundle")
            resolved.append((seg_w, role, seg_spec))
        return resolved

    def _run_chunk_off_db(
        self,
        *,
        plan: Any,
        resolved_segs: list[tuple[Any, str, DispatchedCircuitSpec]],
        pre_verified: dict[int, tuple[int, str]],
        job_dir: Path,
        exec_fn: Callable[[DispatchedCircuitSpec, str, int, int, Path], V2ProofResult],
        lease: ChunkClaimLease,
        coordinator: ChunkClaimCoordinator,
        submitted_at_mono: float,
        cancel_event: threading.Event | None,
    ) -> tuple[list[dict[str, Any]], float, float, Path]:
        """
        Execute one chunk's 8 segments completely off-DB (thread-safe, no Session access).
        Writes new segment proofs into a lease-scoped staging directory so mid-chunk
        crashes NEVER leave orphaned partial proof files inside ``job_dir``.
        """
        t_start = time.monotonic()
        queue_wait_ms = max(0.0, (t_start - submitted_at_mono) * 1000.0)
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError(f"Chunk {plan.chunk_index} cancelled before start")
        coordinator.mark_proving(lease)

        staging_dir = job_dir / f".staging_c{plan.chunk_index}_t{lease.lease_token}"
        staging_dir.mkdir(parents=True, exist_ok=True)
        comp_commit_hex = f"0x{plan.components_commit:064x}"
        seg_records: list[dict[str, Any]] = []
        succeeded = False
        try:
            for seg_w, role, seg_spec in resolved_segs:
                if cancel_event is not None and cancel_event.is_set():
                    raise InterruptedError(f"Chunk {plan.chunk_index} interrupted before segment {seg_w.segment_index}")
                fname = f"chunk_{plan.chunk_index}_segment_{seg_w.segment_index}.proof"
                dst_path = job_dir / fname
                h_in_hex = f"0x{seg_w.hash_in_commit:064x}" if seg_w.hash_in_commit is not None else None
                h_out_hex = f"0x{seg_w.hash_out_commit:064x}"

                if seg_w.segment_index in pre_verified:
                    seg_size, seg_sha = pre_verified[seg_w.segment_index]
                    staged_path = dst_path
                else:
                    if dst_path.exists():
                        raise VersionDispatchError(
                            f"Unregistered proof file already exists at {fname}; refusing silent overwrite"
                        )
                    result = exec_fn(seg_spec, seg_w.prover_toml, plan.chunk_index, seg_w.segment_index, staging_dir)
                    if not result.verified:
                        raise VersionDispatchError(
                            f"V2 proof not verified for chunk {plan.chunk_index} segment {seg_w.segment_index}"
                        )
                    validate_proof_for_spec(
                        seg_spec,
                        result.proof_bytes,
                        proof_protocol_version=result.protocol_version,
                        vk_protocol_version=V2_PROTOCOL_VERSION,
                        vk_sha256=result.vk_sha256,
                        public_input_schema_version=V2_PUBLIC_INPUT_SCHEMA_VERSION,
                    )
                    staged_path = staging_dir / fname
                    if not staged_path.is_file():
                        tmp_p = staging_dir / f".{fname}.{os.getpid()}.{threading.get_ident()}.tmp"
                        tmp_p.write_bytes(result.proof_bytes)
                        tmp_p.replace(staged_path)
                    seg_sha = hashlib.sha256(result.proof_bytes).hexdigest()
                    seg_size = len(result.proof_bytes)

                seg_records.append({
                    "chunk_index": plan.chunk_index,
                    "segment_index": seg_w.segment_index,
                    "segment_id": seg_w.segment_id,
                    "segment_role": role,
                    "file": fname,
                    "path": str(dst_path),
                    "staged_path": str(staged_path),
                    "size_bytes": seg_size,
                    "sha256": seg_sha,
                    "components_commit": comp_commit_hex,
                    "hash_in_commit": h_in_hex,
                    "hash_out_commit": h_out_hex,
                })

            succeeded = True
            duration_ms = max(0.0, (time.monotonic() - t_start) * 1000.0)
            return seg_records, duration_ms, queue_wait_ms, staging_dir
        finally:
            if not succeeded:
                shutil.rmtree(staging_dir, ignore_errors=True)

    def _persist_completed_chunk_atomic(
        self,
        *,
        job_id: UUID,
        chunk_row: Any,
        plan: Any,
        bundle: Any,
        seg_records: list[dict[str, Any]],
        pre_verified: dict[int, tuple[int, str]],
        existing_segs_by_idx: dict[int, Any],
        lease: ChunkClaimLease,
        coordinator: ChunkClaimCoordinator,
        staging_dir: Path,
        sbom_v2_hex: str,
        vuln_v2_hex: str,
        pol_v2_hex: str,
    ) -> list[dict[str, Any]]:
        """Coordinator-only atomic promotion + DB commit for one completed 8-segment chunk."""
        from zkp_service.app.models.zkp_models import SegmentProof

        promoted: list[Path] = []
        try:
            coordinator.validate_lease_for_commit(lease)
            if chunk_row.status == "completed":
                raise ChunkLeaseConflictError(
                    f"Chunk {plan.chunk_index} is already completed in database; refusing overwrite"
                )
            if len(seg_records) != 8 or [r["segment_index"] for r in seg_records] != list(range(8)):
                raise VersionDispatchError(f"Chunk {plan.chunk_index} missing segments at commit")
            comp_commit_hex = f"0x{plan.components_commit:064x}"
            for k in range(7):
                if seg_records[k]["hash_out_commit"] != seg_records[k + 1]["hash_in_commit"]:
                    raise VersionDispatchError(f"Broken proof chain in chunk {plan.chunk_index} at segment {k}")
            for rec in seg_records:
                if rec["components_commit"] != comp_commit_hex:
                    raise VersionDispatchError(f"components_commit mismatch at commit for chunk {plan.chunk_index}")
                src_p = Path(rec.get("staged_path", rec["path"]))
                if not src_p.is_file():
                    raise VersionDispatchError(f"Proof file missing at commit: {rec['file']}")
                actual_bytes = src_p.read_bytes()
                if len(actual_bytes) != rec["size_bytes"] or hashlib.sha256(actual_bytes).hexdigest() != rec["sha256"]:
                    raise VersionDispatchError(f"Proof integrity mismatch at commit: {rec['file']}")

            # Verify no conflicting target exists BEFORE promoting any file
            for rec in seg_records:
                if rec["segment_index"] not in pre_verified:
                    dst_p = Path(rec["path"])
                    if dst_p.exists():
                        raise VersionDispatchError(
                            f"Unregistered proof file already exists at {rec['file']}; refusing silent overwrite"
                        )

            # Promote staged files atomically into canonical job_dir
            for rec in seg_records:
                if rec["segment_index"] not in pre_verified:
                    src_p = Path(rec["staged_path"])
                    dst_p = Path(rec["path"])
                    src_p.replace(dst_p)
                    promoted.append(dst_p)

            now_utc = datetime.now(timezone.utc)
            try:
                for rec in seg_records:
                    s_idx = rec["segment_index"]
                    if s_idx in pre_verified:
                        continue
                    existing_seg = existing_segs_by_idx.get(s_idx)
                    if existing_seg is None:
                        self._session.add(
                            SegmentProof(
                                chunk_id=chunk_row.id,
                                chunk_index=plan.chunk_index,
                                total_chunks=bundle.total_chunks,
                                segment_index=s_idx,
                                proof_artifact=rec["path"],
                                proof_artifact_hash=rec["sha256"],
                                components_commit=rec["components_commit"],
                                hash_in_commit=rec["hash_in_commit"],
                                hash_out_commit=rec["hash_out_commit"],
                                global_sbom_root=sbom_v2_hex,
                                vulnerability_db_root=vuln_v2_hex,
                                policy_hash=pol_v2_hex,
                                status="completed",
                                completed_at=now_utc,
                            )
                        )
                    else:
                        existing_seg.proof_artifact = rec["path"]
                        existing_seg.proof_artifact_hash = rec["sha256"]
                        existing_seg.components_commit = rec["components_commit"]
                        existing_seg.hash_in_commit = rec["hash_in_commit"]
                        existing_seg.hash_out_commit = rec["hash_out_commit"]
                        existing_seg.global_sbom_root = sbom_v2_hex
                        existing_seg.vulnerability_db_root = vuln_v2_hex
                        existing_seg.policy_hash = pol_v2_hex
                        existing_seg.status = "completed"
                        existing_seg.completed_at = now_utc
                chunk_row.status = "completed"
                chunk_row.verified_at = now_utc
                self._session.commit()
            except Exception:
                self._session.rollback()
                for p in promoted:
                    try:
                        p.unlink(missing_ok=True)
                    except Exception:
                        pass
                raise

            coordinator.complete(lease)
            return [
                {k: v for k, v in rec.items() if k not in ("path", "staged_path")}
                for rec in seg_records
            ]
        finally:
            shutil.rmtree(staging_dir, ignore_errors=True)

    def process_multisegment_job(
        self,
        job_id: UUID,
        *,
        bundle: Any,
        archive_dir: Path | None = None,
        user_id: UUID | None = None,
        segment_executor: Callable[[DispatchedCircuitSpec, str, int, int, Path], V2ProofResult] | None = None,
        max_workers: int | None = None,
        max_chunk_retries: int = 0,
        chunk_lease_seconds: float = 1800.0,
        claim_coordinator: ChunkClaimCoordinator | None = None,
        stop_event: threading.Event | None = None,
        on_chunk_progress: Callable[[int, str, float], None] | None = None,
    ) -> ProofJob:
        """
        Execute deterministic, resumable multi-segment V2 proving across every chunk
        ``0..total_chunks-1`` and every segment ``0..7`` (init + 6 mid + final).

        Concurrency model:
          - Coordinator thread owns the SQLAlchemy ``Session`` exclusively.
          - When ``effective_workers == 1`` and ``max_chunk_retries == 0``, executes
            sequentially with per-segment commits (exact backwards-compatible resume).
          - When ``effective_workers > 1`` or ``max_chunk_retries > 0``, executes
            independent chunks concurrently off-DB using exclusive lease-fenced
            claims (``ChunkClaimCoordinator``) and commits each completed 8-segment
            chunk atomically in a single DB transaction.
          - Finalization waits until ALL ``total_chunks`` chunks are verified
            completed, assembles ``manifest.json`` in canonical ``(chunk_index, segment_index)``
            order, and atomically marks ``ProofJob.status = "completed"``.
        """
        import json
        from zkp_service.app.models.zkp_models import ChunkProofSet, SegmentProof, V2JobCommitment
        from zkp_service.app.services.v2_witness_builder import persist_v2_job_commitments

        t_job_start = time.monotonic()
        effective_workers = get_v2_chunk_worker_count(max_workers)
        if isinstance(max_chunk_retries, bool) or not isinstance(max_chunk_retries, int) or max_chunk_retries < 0:
            raise VersionDispatchError(f"Invalid max_chunk_retries: {max_chunk_retries!r}")

        job = self._session.query(ProofJob).filter(ProofJob.id == job_id).one_or_none()
        if job is None:
            raise VersionDispatchError(f"ProofJob {job_id} not found")
        if user_id is not None and str(job.user_id) != str(user_id):
            raise VersionDispatchError(f"Tenant ownership mismatch for ProofJob {job_id}")
        if job.status in ("completed", "failed", "execution_blocked"):
            raise VersionDispatchError(
                f"ProofJob {job_id} is already in terminal state {job.status!r}"
            )
        if job.protocol_version not in (None, V2_PROTOCOL_VERSION):
            raise CrossVersionError(
                f"Cannot run V2 multi-segment proving on protocol_version={job.protocol_version!r}"
            )

        # Validate authoritative DB records (tenant, frozen snapshot, active policy)
        sbom_root_v1, vuln_root_v1, policy_hash_v1 = _resolve_authoritative_commitments(self._session, job)

        expected_total_chunks = 1 << (bundle.depth_class - 5)
        expected_total_segments = expected_total_chunks * 8
        if bundle.total_chunks != expected_total_chunks or bundle.total_segments != expected_total_segments:
            raise VersionDispatchError("Bundle topology counts do not match depth_class")
        if len(bundle.chunk_plans) != expected_total_chunks:
            raise VersionDispatchError(
                f"Expected {expected_total_chunks} chunk plans, got {len(bundle.chunk_plans)}"
            )
        plan_indices = [p.chunk_index for p in bundle.chunk_plans]
        if len(set(plan_indices)) != len(plan_indices):
            raise VersionDispatchError("Duplicate chunk_index detected in bundle.chunk_plans")
        if sorted(plan_indices) != list(range(expected_total_chunks)):
            raise VersionDispatchError(
                f"Incomplete chunk_index coverage in bundle.chunk_plans: expected 0..{expected_total_chunks - 1}"
            )

        sbom_v2_hex = f"0x{bundle.sbom_root_v2:064x}"
        vuln_v2_hex = f"0x{bundle.vulnerability_smt_root_v2:064x}"
        pol_v2_hex = f"0x{bundle.policy_commitment_v2:064x}"

        # Idempotent transactional persistence of version-scoped metadata & V2JobCommitment
        existing_jc = (
            self._session.query(V2JobCommitment)
            .filter(V2JobCommitment.proof_job_id == job.id)
            .one_or_none()
        )
        if existing_jc is None:
            persist_v2_job_commitments(self._session, job.id, bundle)
        else:
            if (
                existing_jc.manifest_digest != bundle.manifest_digest
                or existing_jc.depth_class != bundle.depth_class
                or existing_jc.sbom_root_v2 != sbom_v2_hex
                or existing_jc.vulnerability_smt_root_v2 != vuln_v2_hex
                or existing_jc.policy_commitment_v2 != pol_v2_hex
                or existing_jc.active_component_count != bundle.active_component_count
            ):
                raise VersionDispatchError(
                    f"Existing V2JobCommitment for job {job.id} conflicts with retry bundle"
                )

        if archive_dir is not None:
            job_dir = Path(archive_dir).resolve() / str(job.id)
        else:
            base_root = os.environ.get("V2_ARCHIVE_DIR", "/archive/v2").strip()
            job_dir = Path(base_root).resolve() / str(job.id)
        job_dir.mkdir(parents=True, exist_ok=True)

        # Build default real local executor if none injected
        if segment_executor is None:
            if self._executor is not None:
                def _wrapped_exec(sp: DispatchedCircuitSpec, t: str, _c: int, _s: int, _d: Path) -> V2ProofResult:
                    return self._executor(sp, t)
                exec_fn: Callable[[DispatchedCircuitSpec, str, int, int, Path], V2ProofResult] = _wrapped_exec
            else:
                if os.environ.get("ZKP_V2_RUNTIME_ENABLED") != "1":
                    raise VersionDispatchError(
                        "V2 proving runtime is not enabled on this worker (set ZKP_V2_RUNTIME_ENABLED=1)"
                    )
                def _real_local_exec(sp: DispatchedCircuitSpec, t: str, c_idx: int, s_idx: int, jdir: Path) -> V2ProofResult:
                    return execute_v2_segment_proof_local(
                        sp,
                        t,
                        output_dir=jdir,
                        proof_filename=f"chunk_{c_idx}_segment_{s_idx}.proof",
                        allow_overwrite=False,
                    )
                exec_fn = _real_local_exec
        else:
            exec_fn = segment_executor

        # Mark job running (matches app_security.list_recoverable_proof_jobs & worker/job_lock states)
        job.status = "running"
        self._session.commit()

        metrics = V2OrchestrationMetrics(
            job_id=str(job.id),
            worker_count=effective_workers,
            total_chunks=expected_total_chunks,
        )
        circuits_env = os.environ.get("V2_CIRCUITS_DIR")
        project_root = Path(circuits_env).resolve().parent if circuits_env else None
        sorted_plans = sorted(bundle.chunk_plans, key=lambda p: p.chunk_index)

        # Sequential per-segment commit path (preserves exact segment-level resume when max_workers==1)
        if effective_workers == 1 and max_chunk_retries == 0 and claim_coordinator is None:
            manifest_segments: list[dict[str, Any]] = []
            for plan in sorted_plans:
                if stop_event is not None and stop_event.is_set():
                    raise InterruptedError(f"Job {job.id} interrupted before chunk {plan.chunk_index}")
                t_chunk = time.monotonic()
                resolved_segs = self._validate_chunk_plan(plan, bundle=bundle, project_root=project_root)
                comp_commit_hex = f"0x{plan.components_commit:064x}"
                chunk_row = (
                    self._session.query(ChunkProofSet)
                    .filter(ChunkProofSet.proof_job_id == job.id, ChunkProofSet.chunk_index == plan.chunk_index)
                    .one_or_none()
                )
                if chunk_row is None:
                    chunk_row = ChunkProofSet(
                        proof_job_id=job.id,
                        chunk_index=plan.chunk_index,
                        total_chunks=bundle.total_chunks,
                        component_start=plan.chunk_index * 32,
                        component_count=plan.active_component_count,
                        components_commit=comp_commit_hex,
                        status="running",
                    )
                    self._session.add(chunk_row)
                    self._session.commit()
                elif chunk_row.components_commit != comp_commit_hex or chunk_row.total_chunks != bundle.total_chunks:
                    raise VersionDispatchError(f"Existing ChunkProofSet {plan.chunk_index} conflicts with retry bundle")

                reused_all = True
                for seg_w, role, seg_spec in resolved_segs:
                    fname = f"chunk_{plan.chunk_index}_segment_{seg_w.segment_index}.proof"
                    dst_path = job_dir / fname
                    h_in_hex = f"0x{seg_w.hash_in_commit:064x}" if seg_w.hash_in_commit is not None else None
                    h_out_hex = f"0x{seg_w.hash_out_commit:064x}"

                    existing_seg = (
                        self._session.query(SegmentProof)
                        .filter(SegmentProof.chunk_id == chunk_row.id, SegmentProof.segment_index == seg_w.segment_index)
                        .one_or_none()
                    )
                    if existing_seg is not None and existing_seg.status == "completed":
                        seg_size, seg_sha = self._validate_and_load_existing_segment(
                            existing_seg=existing_seg,
                            seg_spec=seg_spec,
                            dst_path=dst_path,
                            fname=fname,
                            comp_commit_hex=comp_commit_hex,
                            h_in_hex=h_in_hex,
                            h_out_hex=h_out_hex,
                            sbom_v2_hex=sbom_v2_hex,
                            vuln_v2_hex=vuln_v2_hex,
                            pol_v2_hex=pol_v2_hex,
                        )
                    else:
                        reused_all = False
                        if dst_path.exists():
                            raise VersionDispatchError(
                                f"Unregistered proof file already exists at {fname}; refusing silent overwrite"
                            )
                        result = exec_fn(seg_spec, seg_w.prover_toml, plan.chunk_index, seg_w.segment_index, job_dir)
                        if not result.verified:
                            raise VersionDispatchError(
                                f"V2 proof not verified for chunk {plan.chunk_index} segment {seg_w.segment_index}"
                            )
                        validate_proof_for_spec(
                            seg_spec,
                            result.proof_bytes,
                            proof_protocol_version=result.protocol_version,
                            vk_protocol_version=V2_PROTOCOL_VERSION,
                            vk_sha256=result.vk_sha256,
                            public_input_schema_version=V2_PUBLIC_INPUT_SCHEMA_VERSION,
                        )
                        if not dst_path.is_file():
                            tmp_p = job_dir / f".{fname}.{os.getpid()}.{threading.get_ident()}.tmp"
                            tmp_p.write_bytes(result.proof_bytes)
                            tmp_p.replace(dst_path)
                        seg_sha = hashlib.sha256(result.proof_bytes).hexdigest()
                        seg_size = len(result.proof_bytes)

                        t_db = time.monotonic()
                        if existing_seg is None:
                            seg_row = SegmentProof(
                                chunk_id=chunk_row.id,
                                chunk_index=plan.chunk_index,
                                total_chunks=bundle.total_chunks,
                                segment_index=seg_w.segment_index,
                                proof_artifact=str(dst_path),
                                proof_artifact_hash=seg_sha,
                                components_commit=comp_commit_hex,
                                hash_in_commit=h_in_hex,
                                hash_out_commit=h_out_hex,
                                global_sbom_root=sbom_v2_hex,
                                vulnerability_db_root=vuln_v2_hex,
                                policy_hash=pol_v2_hex,
                                status="completed",
                                completed_at=datetime.now(timezone.utc),
                            )
                            self._session.add(seg_row)
                        else:
                            existing_seg.proof_artifact = str(dst_path)
                            existing_seg.proof_artifact_hash = seg_sha
                            existing_seg.components_commit = comp_commit_hex
                            existing_seg.hash_in_commit = h_in_hex
                            existing_seg.hash_out_commit = h_out_hex
                            existing_seg.global_sbom_root = sbom_v2_hex
                            existing_seg.vulnerability_db_root = vuln_v2_hex
                            existing_seg.policy_hash = pol_v2_hex
                            existing_seg.status = "completed"
                            existing_seg.completed_at = datetime.now(timezone.utc)
                        self._session.commit()
                        metrics.persistence_ms += (time.monotonic() - t_db) * 1000.0

                    manifest_segments.append({
                        "chunk_index": plan.chunk_index,
                        "segment_index": seg_w.segment_index,
                        "segment_id": seg_w.segment_id,
                        "segment_role": role,
                        "file": fname,
                        "size_bytes": seg_size,
                        "sha256": seg_sha,
                        "components_commit": comp_commit_hex,
                        "hash_in_commit": h_in_hex,
                        "hash_out_commit": h_out_hex,
                    })

                t_db = time.monotonic()
                chunk_row.status = "completed"
                chunk_row.verified_at = datetime.now(timezone.utc)
                self._session.commit()
                metrics.persistence_ms += (time.monotonic() - t_db) * 1000.0
                c_ms = (time.monotonic() - t_chunk) * 1000.0
                metrics.chunk_durations_ms[plan.chunk_index] = round(c_ms, 3)
                metrics.completion_order.append(plan.chunk_index)
                metrics.peak_in_flight = 1
                if reused_all:
                    metrics.chunks_reused += 1
                else:
                    metrics.chunks_completed += 1
                if on_chunk_progress is not None:
                    on_chunk_progress(plan.chunk_index, "completed", c_ms)
            metrics.chunk_wall_ms = sum(metrics.chunk_durations_ms.values())
        else:
            # Parallel chunk fan-out coordinator path (off-DB worker threads, atomic per-chunk commits)
            coordinator = claim_coordinator or ChunkClaimCoordinator(lease_seconds=chunk_lease_seconds)
            results_by_chunk: dict[int, list[dict[str, Any]]] = {}
            chunk_rows_by_idx: dict[int, Any] = {}
            existing_segs_map: dict[int, dict[int, Any]] = {}
            pre_verified_map: dict[int, dict[int, tuple[int, str]]] = {}
            resolved_segs_map: dict[int, list[tuple[Any, str, DispatchedCircuitSpec]]] = {}
            pending_plans: list[Any] = []

            # Phase 1: Coordinator prepares/validates ALL chunks before launching parallel workers
            for plan in sorted_plans:
                resolved_segs = self._validate_chunk_plan(plan, bundle=bundle, project_root=project_root)
                resolved_segs_map[plan.chunk_index] = resolved_segs
                comp_commit_hex = f"0x{plan.components_commit:064x}"
                chunk_row = (
                    self._session.query(ChunkProofSet)
                    .filter(ChunkProofSet.proof_job_id == job.id, ChunkProofSet.chunk_index == plan.chunk_index)
                    .one_or_none()
                )
                if chunk_row is None:
                    chunk_row = ChunkProofSet(
                        proof_job_id=job.id,
                        chunk_index=plan.chunk_index,
                        total_chunks=bundle.total_chunks,
                        component_start=plan.chunk_index * 32,
                        component_count=plan.active_component_count,
                        components_commit=comp_commit_hex,
                        status="pending",
                    )
                    self._session.add(chunk_row)
                    self._session.commit()
                elif chunk_row.components_commit != comp_commit_hex or chunk_row.total_chunks != bundle.total_chunks:
                    raise VersionDispatchError(f"Existing ChunkProofSet {plan.chunk_index} conflicts with retry bundle")

                chunk_rows_by_idx[plan.chunk_index] = chunk_row
                existing_segs = (
                    self._session.query(SegmentProof)
                    .filter(SegmentProof.chunk_id == chunk_row.id)
                    .all()
                )
                by_sidx = {s.segment_index: s for s in existing_segs}
                existing_segs_map[plan.chunk_index] = by_sidx

                pre_v: dict[int, tuple[int, str]] = {}
                reused_records: list[dict[str, Any]] = []
                for seg_w, role, seg_spec in resolved_segs:
                    ex_seg = by_sidx.get(seg_w.segment_index)
                    if ex_seg is not None and ex_seg.status == "completed":
                        fname = f"chunk_{plan.chunk_index}_segment_{seg_w.segment_index}.proof"
                        dst_path = job_dir / fname
                        h_in_hex = f"0x{seg_w.hash_in_commit:064x}" if seg_w.hash_in_commit is not None else None
                        h_out_hex = f"0x{seg_w.hash_out_commit:064x}"
                        seg_size, seg_sha = self._validate_and_load_existing_segment(
                            existing_seg=ex_seg,
                            seg_spec=seg_spec,
                            dst_path=dst_path,
                            fname=fname,
                            comp_commit_hex=comp_commit_hex,
                            h_in_hex=h_in_hex,
                            h_out_hex=h_out_hex,
                            sbom_v2_hex=sbom_v2_hex,
                            vuln_v2_hex=vuln_v2_hex,
                            pol_v2_hex=pol_v2_hex,
                        )
                        pre_v[seg_w.segment_index] = (seg_size, seg_sha)
                        reused_records.append({
                            "chunk_index": plan.chunk_index,
                            "segment_index": seg_w.segment_index,
                            "segment_id": seg_w.segment_id,
                            "segment_role": role,
                            "file": fname,
                            "size_bytes": seg_size,
                            "sha256": seg_sha,
                            "components_commit": comp_commit_hex,
                            "hash_in_commit": h_in_hex,
                            "hash_out_commit": h_out_hex,
                        })

                pre_verified_map[plan.chunk_index] = pre_v
                if len(pre_v) == 8 and chunk_row.status == "completed":
                    coordinator.mark_completed_existing(job.id, plan.chunk_index)
                    results_by_chunk[plan.chunk_index] = reused_records
                    metrics.chunks_reused += 1
                    metrics.completion_order.append(plan.chunk_index)
                    if on_chunk_progress is not None:
                        on_chunk_progress(plan.chunk_index, "reused", 0.0)
                else:
                    pending_plans.append(plan)

            # Phase 2: Bounded parallel chunk execution with exclusive leases & bounded retry
            cancel_event = threading.Event()
            if stop_event is not None and stop_event.is_set():
                cancel_event.set()
            first_error: BaseException | None = None
            t_chunks_wall_start = time.monotonic()

            with ThreadPoolExecutor(max_workers=effective_workers, thread_name_prefix="v2-chunk") as pool:
                in_flight: dict[Future, tuple[Any, ChunkClaimLease]] = {}
                queue_plans = list(pending_plans)

                def _submit_available() -> None:
                    nonlocal queue_plans
                    while queue_plans and len(in_flight) < effective_workers and not cancel_event.is_set():
                        if stop_event is not None and stop_event.is_set():
                            cancel_event.set()
                            break
                        plan_next = queue_plans.pop(0)
                        owner = f"coord:{os.getpid()}:{_uuid_mod.uuid4().hex[:8]}"
                        lease = coordinator.try_claim(
                            job.id,
                            plan_next.chunk_index,
                            owner,
                            max_retries=max_chunk_retries,
                        )
                        if lease is None:
                            metrics.duplicate_claims_rejected += 1
                            continue
                        c_row = chunk_rows_by_idx[plan_next.chunk_index]
                        c_row.status = "running"
                        self._session.commit()
                        submitted_at = time.monotonic()
                        fut = pool.submit(
                            self._run_chunk_off_db,
                            plan=plan_next,
                            resolved_segs=resolved_segs_map[plan_next.chunk_index],
                            pre_verified=pre_verified_map[plan_next.chunk_index],
                            job_dir=job_dir,
                            exec_fn=exec_fn,
                            lease=lease,
                            coordinator=coordinator,
                            submitted_at_mono=submitted_at,
                            cancel_event=cancel_event,
                        )
                        in_flight[fut] = (plan_next, lease)
                        if len(in_flight) > metrics.peak_in_flight:
                            metrics.peak_in_flight = len(in_flight)

                _submit_available()
                while in_flight:
                    done, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
                    for fut in done:
                        plan_done, lease_done = in_flight.pop(fut)
                        c_idx = plan_done.chunk_index
                        try:
                            seg_records, dur_ms, q_wait_ms, staging_dir = fut.result()
                        except BaseException as exc:
                            is_interrupted = isinstance(exc, InterruptedError) or cancel_event.is_set()
                            new_state = coordinator.fail(
                                lease_done,
                                max_retries=max_chunk_retries,
                                interrupted=is_interrupted,
                            )
                            if new_state == "retryable" and not cancel_event.is_set():
                                metrics.chunks_retried += 1
                                chunk_rows_by_idx[c_idx].status = "pending"
                                self._session.commit()
                                queue_plans.append(plan_done)
                                if on_chunk_progress is not None:
                                    on_chunk_progress(c_idx, "retryable", 0.0)
                                continue
                            chunk_rows_by_idx[c_idx].status = "failed"
                            self._session.commit()
                            if first_error is None:
                                first_error = exc
                            cancel_event.set()
                            if on_chunk_progress is not None:
                                on_chunk_progress(c_idx, new_state, 0.0)
                            continue

                        t_db = time.monotonic()
                        try:
                            manifest_entries = self._persist_completed_chunk_atomic(
                                job_id=job.id,
                                chunk_row=chunk_rows_by_idx[c_idx],
                                plan=plan_done,
                                bundle=bundle,
                                seg_records=seg_records,
                                pre_verified=pre_verified_map[c_idx],
                                existing_segs_by_idx=existing_segs_map[c_idx],
                                lease=lease_done,
                                coordinator=coordinator,
                                staging_dir=staging_dir,
                                sbom_v2_hex=sbom_v2_hex,
                                vuln_v2_hex=vuln_v2_hex,
                                pol_v2_hex=pol_v2_hex,
                            )
                        except BaseException as exc:
                            coordinator.fail(lease_done, max_retries=0, interrupted=False)
                            if first_error is None:
                                first_error = exc
                            cancel_event.set()
                            continue
                        metrics.persistence_ms += (time.monotonic() - t_db) * 1000.0
                        metrics.queue_wait_ms += q_wait_ms
                        metrics.chunk_durations_ms[c_idx] = round(dur_ms, 3)
                        metrics.completion_order.append(c_idx)
                        metrics.chunks_completed += 1
                        results_by_chunk[c_idx] = manifest_entries
                        if on_chunk_progress is not None:
                            on_chunk_progress(c_idx, "completed", dur_ms)

                    _submit_available()

            metrics.chunk_wall_ms = max(0.0, (time.monotonic() - t_chunks_wall_start) * 1000.0)
            if first_error is not None:
                metrics.total_ms = (time.monotonic() - t_job_start) * 1000.0
                self.last_orchestration_metrics = metrics
                raise first_error

            # Phase 3: Strict coordinator-only completeness & canonical ordering gate
            if sorted(results_by_chunk.keys()) != list(range(expected_total_chunks)):
                missing = sorted(set(range(expected_total_chunks)) - set(results_by_chunk.keys()))
                metrics.total_ms = (time.monotonic() - t_job_start) * 1000.0
                self.last_orchestration_metrics = metrics
                raise VersionDispatchError(
                    f"Cannot finalize V2 job {job.id}: missing chunk results {missing}"
                )

            manifest_segments = []
            for c_idx in range(expected_total_chunks):
                segs = results_by_chunk[c_idx]
                if len(segs) != 8 or [s["segment_index"] for s in segs] != list(range(8)):
                    raise VersionDispatchError(f"Chunk {c_idx} incomplete or out of order at finalization")
                manifest_segments.extend(segs)

        # Persist canonical manifest.json atomically and mark ProofJob completed
        t_agg = time.monotonic()
        if len(manifest_segments) != expected_total_segments:
            raise VersionDispatchError(
                f"Expected {expected_total_segments} total segments at finalization, got {len(manifest_segments)}"
            )
        manifest_payload = {
            "job_id": str(job.id),
            "protocol_version": V2_PROTOCOL_VERSION,
            "public_input_schema_version": V2_PUBLIC_INPUT_SCHEMA_VERSION,
            "manifest_digest": bundle.manifest_digest,
            "depth_class": bundle.depth_class,
            "total_chunks": bundle.total_chunks,
            "total_segments": bundle.total_segments,
            "active_component_count": bundle.active_component_count,
            "sbom_root_v2": sbom_v2_hex,
            "vulnerability_smt_root_v2": vuln_v2_hex,
            "policy_commitment_v2": pol_v2_hex,
            "policy_id_field": f"0x{bundle.policy_id_field:064x}",
            "policy_revision": bundle.policy.revision,
            "policy_max_cvss_int": bundle.policy.max_cvss_int,
            "policy_min_coverage_pct": bundle.policy.min_coverage_pct,
            "policy_allow_unscored": bundle.policy.allow_unscored,
            "policy_ecosystem_mask": bundle.policy.ecosystem_mask,
            "segments": manifest_segments,
        }
        manifest_bytes = json.dumps(manifest_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        manifest_path = job_dir / "manifest.json"
        if manifest_path.exists():
            if manifest_path.read_bytes() != manifest_bytes:
                raise VersionDispatchError("Refusing to overwrite conflicting existing manifest.json")
        else:
            tmp_m = job_dir / f".manifest.json.{os.getpid()}.{threading.get_ident()}.tmp"
            tmp_m.write_bytes(manifest_bytes)
            tmp_m.replace(manifest_path)

        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        try:
            job.sbom_root = sbom_root_v1
            job.vulnerability_db_root = vuln_root_v1
            job.policy_hash = policy_hash_v1
            job.proof_artifact = str(manifest_path)
            job.proof_archive_hash = manifest_sha
            job.completed_at = datetime.now(timezone.utc)
            job.status = "completed"
            self._session.commit()
        except Exception:
            self._session.rollback()
            raise
        metrics.aggregation_ms = max(0.0, (time.monotonic() - t_agg) * 1000.0)
        metrics.total_ms = max(0.0, (time.monotonic() - t_job_start) * 1000.0)
        self.last_orchestration_metrics = metrics
        return job
