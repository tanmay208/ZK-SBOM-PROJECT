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
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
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
            dst_proof = persist_dir / f"{verified_spec.segment_id}.proof"
            tmp_proof = persist_dir / f".{verified_spec.segment_id}.proof.tmp"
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


class V2ProverService:
    """
    Worker-facing V2 proving service.
    Executes real V2 proving when an executor is supplied (or enabled via
    ZKP_V2_RUNTIME_ENABLED=1) and fails closed with ZERO fallback to V1 otherwise.
    """

    def __init__(
        self,
        session: Session,
        *,
        executor: Callable[[DispatchedCircuitSpec, str], V2ProofResult] | None = None,
    ) -> None:
        self._session = session
        self._executor = executor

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

        if prover_toml is None:
            if spec.segment_role == "init" and spec.depth_class is not None:
                toml_str, _ = build_v2_init_prover_toml(spec.depth_class)
            else:
                raise VersionDispatchError(
                    f"Explicit prover_toml required for V2 segment {spec.segment_id}"
                )
        else:
            toml_str = prover_toml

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

        job.status = "completed"
        job.proof_archive_hash = result.proof_sha256
        job.completed_at = datetime.now(timezone.utc)
        if result.proof_path:
            job.proof_artifact = result.proof_path
        self._session.commit()
        return job
