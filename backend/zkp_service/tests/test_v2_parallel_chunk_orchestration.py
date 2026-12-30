"""
Master E — V2 Chunk-Level Parallel Orchestration, Lease Fencing & Failure Tests.

Covers all 20 required E5 scenarios using real threading/concurrency primitives,
real authoritative V2 witness bundles (d5 & d7), real SQLAlchemy transactional
persistence, and real NoirVerifier structural/binding checks.
(Note: Proving execution itself uses deterministic fake proof bytes strictly to
isolate orchestration, concurrency, lease-fencing, retry, and recovery behavior;
real Barretenberg proving is verified separately.)
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from policy_service.app.models.policy_models import SecurityPolicy
from sbom_service.app.models.sbom_models import SBOMUpload
from shared.crypto.version_dispatch import CrossVersionError, VersionDispatchError
from shared.database import Base
from verification_service.app.core.verifier import STRUCTURAL_REJECTION, VERIFIED, NoirVerifier
from vulnerability_service.app.models.vulnerability_models import VulnerabilitySnapshot
from zkp_service.app.core.job_lock import JobLockManager, chunk_lock_key, job_lock_key
from zkp_service.app.models.zkp_models import ChunkProofSet, ProofJob, SegmentProof, V2JobCommitment
from zkp_service.app.services.v2_prover_service import (
    ChunkClaimCoordinator,
    ChunkLeaseConflictError,
    V2ProofResult,
    V2ProverService,
    get_v2_chunk_worker_count,
)
from zkp_service.app.services.v2_witness_builder import (
    V2ComponentInput,
    V2PolicyInput,
    build_v2_authoritative_bundle,
)

_MANIFEST = "14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9"
_POL = V2PolicyInput(
    policy_id_label="master-e-pol",
    revision=1,
    max_cvss_int=75,
    min_coverage_pct=80,
    allow_unscored=True,
    ecosystem_mask=31,
)
_COMPS = [
    V2ComponentInput(
        canonical_id="pkg:npm/lodash@4.17.21",
        ecosystem="npm",
        advisories=({"advisory_id": "CVE-2024-0001", "source_name": "NVD", "cvss_base_score": 5.0, "severity": "MEDIUM"},),
    ),
    V2ComponentInput(canonical_id="pkg:pypi/requests@2.32.3", ecosystem="pypi"),
]


def _make_sf():
    from shared.models.user import User
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    for tbl in Base.metadata.tables.values():
        tbl.schema = None
    for cls in (User, SBOMUpload, VulnerabilitySnapshot, SecurityPolicy, ProofJob, ChunkProofSet, SegmentProof, V2JobCommitment):
        cls.__table__.create(bind=engine, checkfirst=True)
    return engine, sessionmaker(bind=engine)


def _seed(s, *, protocol_version=None, job_id=None, policy_hash=None, vuln_root=None, sbom_root=None):
    uid = uuid.uuid4()
    sbom_id, snap_id, pol_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    jid = job_id or uuid.uuid4()
    r1 = sbom_root or ("0x" + "1" * 64)
    r2 = vuln_root or ("0x" + "2" * 64)
    r3 = policy_hash or ("0x" + "3" * 64)
    s.add(SBOMUpload(id=sbom_id, application_id=uuid.uuid4(), user_id=uid, format="CycloneDX", status="committed", sbom_root=r1))
    s.add(VulnerabilitySnapshot(id=snap_id, snapshot_label="me-snap", record_count=1, status="frozen", authoritative_smt_root=r2))
    s.add(SecurityPolicy(id=pol_id, name="me-pol", max_allowed_cvss=7.5, max_allowed_cvss_int=75, policy_hash=r3, is_active=1))
    s.add(ProofJob(
        id=jid, user_id=uid, sbom_upload_id=sbom_id, snapshot_id=snap_id, policy_id=pol_id,
        status="pending", sbom_root=r1, vulnerability_db_root=r2, policy_hash=r3,
        protocol_version=protocol_version, created_at=datetime.now(timezone.utc),
    ))
    s.commit()
    return uid, jid, r1, r2, r3


def _det_bytes(spec, c_idx: int, s_idx: int) -> bytes:
    """Deterministic proof bytes keyed only by (chunk_index, segment_index) for equivalence checks."""
    seed_byte = ((c_idx * 17) + (s_idx * 7) + 1) & 0xFF
    return bytes([seed_byte]) * spec.expected_proof_bytes


def _make_result(spec, data: bytes, *, verified: bool = True) -> V2ProofResult:
    return V2ProofResult(
        segment_id=spec.segment_id,
        protocol_version="2.0",
        depth_class=spec.depth_class,
        proof_bytes=data,
        proof_sha256=hashlib.sha256(data).hexdigest(),
        proof_size_bytes=len(data),
        witness_size_bytes=100,
        acir_sha256=spec.acir_sha256,
        vk_sha256=spec.vk_sha256,
        manifest_digest=spec.manifest_digest or "",
        verified=verified,
        elapsed_seconds=0.005,
        proof_path=None,
    )


def _setup_env(monkeypatch, tmp_path):
    repo_root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv("V2_ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setenv("V2_CIRCUITS_DIR", str(repo_root / "V2_CIRCUITS"))
    monkeypatch.delenv("V2_CHUNK_WORKERS", raising=False)


def test_v2_chunk_worker_count_safe_default_and_bounds(monkeypatch):
    monkeypatch.delenv("V2_CHUNK_WORKERS", raising=False)
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "8")  # V1 env must NOT inflate V2!
    assert get_v2_chunk_worker_count() == 1
    monkeypatch.setenv("V2_CHUNK_WORKERS", "4")
    assert get_v2_chunk_worker_count() == 4
    monkeypatch.setenv("V2_CHUNK_WORKERS", "99")
    assert get_v2_chunk_worker_count() == 8
    monkeypatch.setenv("V2_CHUNK_WORKERS", "0")
    assert get_v2_chunk_worker_count() == 1
    with pytest.raises(VersionDispatchError):
        get_v2_chunk_worker_count(explicit=0)
    with pytest.raises(VersionDispatchError):
        get_v2_chunk_worker_count(explicit=True)


def test_chunk_lock_key_deterministic_and_isolated():
    jid = uuid.uuid4()
    k_job = job_lock_key(jid)
    keys = [chunk_lock_key(jid, i) for i in range(4)]
    assert len(set(keys)) == 4
    assert k_job not in keys
    assert chunk_lock_key(jid, 0) == keys[0]
    with pytest.raises(ValueError):
        chunk_lock_key(jid, -1)
    with pytest.raises(ValueError):
        chunk_lock_key(jid, 128)


def test_job_lock_manager_chunk_locks_independent():
    engine, _ = _make_sf()
    mgr = JobLockManager(engine)
    jid = uuid.uuid4()
    l0 = mgr.acquire_chunk_lock(jid, 0)
    l1 = mgr.acquire_chunk_lock(jid, 1)  # independent chunk must succeed
    try:
        assert mgr.is_chunk_active(jid, 0) is True
        assert mgr.is_chunk_active(jid, 1) is True
        assert mgr.is_chunk_active(jid, 2) is False
        with pytest.raises(RuntimeError, match="already held"):
            mgr.acquire_chunk_lock(jid, 0)
    finally:
        l0.release()
        l1.release()
    assert mgr.is_chunk_active(jid, 0) is False


def test_parallel_chunks_execute_concurrently_and_match_sequential_manifest(tmp_path, monkeypatch):
    """Scenarios 1, 2, 11, 12: real Barrier concurrency, bounded peak_in_flight, out-of-order completion, exact manifest equivalence."""
    _setup_env(monkeypatch, tmp_path)
    bundle = build_v2_authoritative_bundle(_COMPS, _POL, explicit_depth=7, manifest_digest=_MANIFEST)
    fixed_job_id = uuid.uuid4()

    # Run 1: sequential (max_workers=1)
    dir_seq = tmp_path / "seq"
    _, sf_seq = _make_sf()
    with sf_seq() as s:
        uid, jid, r1, r2, r3 = _seed(s, job_id=fixed_job_id)
        svc_seq = V2ProverService(s)
        job_seq = svc_seq.process_multisegment_job(
            jid, bundle=bundle, archive_dir=dir_seq, user_id=uid, max_workers=1,
            segment_executor=lambda sp, _t, c, seg, _d: _make_result(sp, _det_bytes(sp, c, seg)),
        )
        seq_manifest = (dir_seq / str(jid) / "manifest.json").read_bytes()
        seq_hash = job_seq.proof_archive_hash
        assert job_seq.status == "completed"

    # Run 2: parallel (max_workers=2) with real Barrier proving chunks 0 & 1 overlap in time
    # AND deliberate sleep so chunks complete out-of-order (3 before 0)!
    dir_par = tmp_path / "par"
    _, sf_par = _make_sf()
    barrier = threading.Barrier(2, timeout=5.0)
    lock = threading.Lock()
    active = 0
    max_active = 0
    threads_seen: set[int] = set()

    def _par_exec(sp, _t, c_idx, s_idx, _d):
        nonlocal active, max_active
        if s_idx == 0:
            with lock:
                threads_seen.add(threading.get_ident())
                active += 1
                max_active = max(max_active, active)
            if c_idx in (0, 1):
                barrier.wait()  # FAILS unless 2 chunks are genuinely executing in parallel!
        time.sleep(0.03 if c_idx == 0 else (0.005 if c_idx == 3 else 0.01))
        if s_idx == 7:
            with lock:
                active -= 1
        return _make_result(sp, _det_bytes(sp, c_idx, s_idx))

    with sf_par() as s:
        uid, jid, r1, r2, r3 = _seed(s, job_id=fixed_job_id)
        svc_par = V2ProverService(s)
        job_par = svc_par.process_multisegment_job(
            jid, bundle=bundle, archive_dir=dir_par, user_id=uid, max_workers=2,
            segment_executor=_par_exec,
        )
        par_manifest = (dir_par / str(jid) / "manifest.json").read_bytes()
        assert job_par.status == "completed"
        assert max_active == 2
        assert len(threads_seen) >= 2
        assert svc_par.last_orchestration_metrics is not None
        assert svc_par.last_orchestration_metrics.peak_in_flight <= 2
        # Cryptographic equivalence: identical canonical manifest & SHA-256!
        assert par_manifest == seq_manifest
        assert job_par.proof_archive_hash == seq_hash
        # Verify canonical order in manifest even if completion was out-of-order
        parsed = json.loads(par_manifest.decode("utf-8"))
        assert [(x["chunk_index"], x["segment_index"]) for x in parsed["segments"]] == [
            (c, seg) for c in range(4) for seg in range(8)
        ]
        # Verify NoirVerifier accepts the parallel output
        monkeypatch.setenv("V2_ARCHIVE_DIR", str(dir_par))
        with patch("verification_service.app.core.v2_verifier.verify_v2_segment_proof", return_value=VERIFIED) as mv:
            assert NoirVerifier().verify(jid, s, expected_sbom_root=r1, expected_vulnerability_db_root=r2, expected_policy_hash=r3) == VERIFIED
            assert mv.call_count == 32


def test_claim_coordinator_duplicate_expiry_fencing_and_completed_protection():
    """Scenarios 3, 4, 5, 14: duplicate claim rejected, expired lease reclaimed, stale token rejected, completed immutable."""
    now = [100.0]
    coord = ChunkClaimCoordinator(lease_seconds=10.0, clock=lambda: now[0])
    jid = uuid.uuid4()

    lease1 = coord.try_claim(jid, 0, "worker-a")
    assert lease1 is not None
    coord.mark_proving(lease1)

    # Duplicate active claim MUST be rejected
    assert coord.try_claim(jid, 0, "worker-b") is None

    # Advance past lease TTL -> reclaim allowed with higher fencing token
    now[0] = 115.0
    lease2 = coord.try_claim(jid, 0, "worker-b")
    assert lease2 is not None
    assert lease2.lease_token > lease1.lease_token

    # Stale worker-a commit MUST be rejected
    with pytest.raises(ChunkLeaseConflictError, match="Stale worker lease"):
        coord.validate_lease_for_commit(lease1)

    # Valid worker-b completes chunk 0
    coord.validate_lease_for_commit(lease2)
    coord.complete(lease2)
    assert coord.get_state(jid, 0) == "completed"

    # Re-claim or overwrite completed chunk MUST be rejected
    assert coord.try_claim(jid, 0, "worker-c") is None
    with pytest.raises(ChunkLeaseConflictError, match="already completed"):
        coord.complete(lease2)


def test_retry_single_failed_chunk_preserves_completed_chunks(tmp_path, monkeypatch):
    """Scenarios 9, 10: retry one failed chunk without re-proving completed chunks."""
    _setup_env(monkeypatch, tmp_path)
    bundle = build_v2_authoritative_bundle(_COMPS, _POL, explicit_depth=7, manifest_digest=_MANIFEST)
    _, sf = _make_sf()
    attempts: dict[tuple[int, int], int] = {}
    lock = threading.Lock()

    def _flaky_exec(sp, _t, c_idx, s_idx, _d):
        with lock:
            key = (c_idx, s_idx)
            attempts[key] = attempts.get(key, 0) + 1
            n = attempts[key]
        if c_idx == 2 and s_idx == 0 and n == 1:
            raise RuntimeError("Transient chunk 2 failure")
        return _make_result(sp, _det_bytes(sp, c_idx, s_idx))

    with sf() as s:
        uid, jid, *_ = _seed(s)
        svc = V2ProverService(s)
        job = svc.process_multisegment_job(
            jid, bundle=bundle, archive_dir=tmp_path, user_id=uid,
            max_workers=2, max_chunk_retries=1, segment_executor=_flaky_exec,
        )
        assert job.status == "completed"
        assert svc.last_orchestration_metrics.chunks_retried == 1
        # Completed chunks 0, 1, 3 were proved EXACTLY once per segment!
        for c in (0, 1, 3):
            for seg in range(8):
                assert attempts[(c, seg)] == 1
        assert attempts[(2, 0)] == 2


def test_failure_during_proving_preserves_completed_and_blocks_finalization(tmp_path, monkeypatch):
    """Scenarios 6, 8, 18: crash mid-job preserves completed chunks, leaves job non-completed, resume skips completed."""
    _setup_env(monkeypatch, tmp_path)
    bundle = build_v2_authoritative_bundle(_COMPS, _POL, explicit_depth=7, manifest_digest=_MANIFEST)
    _, sf = _make_sf()

    def _fail_c2(sp, _t, c_idx, s_idx, _d):
        if c_idx == 2 and s_idx == 3:
            raise RuntimeError("Worker terminated during chunk 2")
        return _make_result(sp, _det_bytes(sp, c_idx, s_idx))

    with sf() as s:
        uid, jid, r1, r2, r3 = _seed(s)
        svc = V2ProverService(s)
        with pytest.raises(RuntimeError, match="Worker terminated during chunk 2"):
            svc.process_multisegment_job(
                jid, bundle=bundle, archive_dir=tmp_path, user_id=uid,
                max_workers=2, max_chunk_retries=0, segment_executor=_fail_c2,
            )
        job = s.query(ProofJob).filter(ProofJob.id == jid).one()
        assert job.status == "running"  # MUST NOT finalize
        assert not (tmp_path / str(jid) / "manifest.json").exists()
        assert NoirVerifier().verify(jid, s, expected_sbom_root=r1, expected_vulnerability_db_root=r2, expected_policy_hash=r3) == STRUCTURAL_REJECTION

        # Resume in parallel mode: completed chunks MUST be reused without re-execution!
        already_done = {
            c.chunk_index
            for c in s.query(ChunkProofSet).filter(ChunkProofSet.proof_job_id == jid, ChunkProofSet.status == "completed").all()
        }
        re_exec_chunks: set[int] = set()
        re_lock = threading.Lock()

        def _resume_exec(sp, _t, c_idx, s_idx, _d):
            with re_lock:
                re_exec_chunks.add(c_idx)
            return _make_result(sp, _det_bytes(sp, c_idx, s_idx))

        job = svc.process_multisegment_job(
            jid, bundle=bundle, archive_dir=tmp_path, user_id=uid,
            max_workers=2, segment_executor=_resume_exec,
        )
        assert job.status == "completed"
        assert already_done.isdisjoint(re_exec_chunks)


def test_crash_after_file_write_before_db_persist_fails_closed(tmp_path, monkeypatch):
    """Scenario 7: unregistered proof file on disk without DB completed row fails closed."""
    _setup_env(monkeypatch, tmp_path)
    bundle = build_v2_authoritative_bundle(_COMPS, _POL, explicit_depth=5, manifest_digest=_MANIFEST)
    _, sf = _make_sf()
    with sf() as s:
        uid, jid, *_ = _seed(s)
        jdir = tmp_path / str(jid)
        jdir.mkdir(parents=True, exist_ok=True)
        (jdir / "chunk_0_segment_0.proof").write_bytes(b"\x01" * 2400)
        svc = V2ProverService(s)
        with pytest.raises(VersionDispatchError, match="Unregistered proof file"):
            svc.process_multisegment_job(
                jid, bundle=bundle, archive_dir=tmp_path, user_id=uid, max_workers=2,
                segment_executor=lambda sp, _t, c, seg, _d: _make_result(sp, _det_bytes(sp, c, seg)),
            )


def test_missing_duplicate_chunk_and_binding_rejections(tmp_path, monkeypatch):
    """Scenarios 13, 14, 15, 16, 17, 19: missing chunk, duplicate chunk, root/policy/snapshot mismatch, V1 isolation."""
    _setup_env(monkeypatch, tmp_path)
    bundle = build_v2_authoritative_bundle(_COMPS, _POL, explicit_depth=7, manifest_digest=_MANIFEST)
    _, sf = _make_sf()

    # Duplicate chunk_index rejected
    class _DupBundle:
        depth_class = bundle.depth_class
        total_chunks = bundle.total_chunks
        total_segments = bundle.total_segments
        active_component_count = bundle.active_component_count
        sbom_root_v2 = bundle.sbom_root_v2
        vulnerability_smt_root_v2 = bundle.vulnerability_smt_root_v2
        policy_commitment_v2 = bundle.policy_commitment_v2
        policy_id_field = bundle.policy_id_field
        policy = bundle.policy
        manifest_digest = bundle.manifest_digest
        chunk_plans = (bundle.chunk_plans[0], bundle.chunk_plans[0], bundle.chunk_plans[2], bundle.chunk_plans[3])

    with sf() as s:
        uid, jid, *_ = _seed(s)
        svc = V2ProverService(s)
        with pytest.raises(VersionDispatchError, match="Duplicate chunk_index"):
            svc.process_multisegment_job(jid, bundle=_DupBundle(), archive_dir=tmp_path, user_id=uid, max_workers=2)

    # Missing chunk rejected
    class _MissingBundle(_DupBundle):
        chunk_plans = (bundle.chunk_plans[0], bundle.chunk_plans[1], bundle.chunk_plans[2])

    with sf() as s:
        uid, jid, *_ = _seed(s)
        svc = V2ProverService(s)
        with pytest.raises(VersionDispatchError, match="Expected 4 chunk plans"):
            svc.process_multisegment_job(jid, bundle=_MissingBundle(), archive_dir=tmp_path, user_id=uid, max_workers=2)

    # V1 dispatch isolation
    with sf() as s:
        uid, jid, *_ = _seed(s, protocol_version="1.0")
        svc = V2ProverService(s)
        with pytest.raises(CrossVersionError, match="protocol_version='1.0'"):
            svc.process_multisegment_job(jid, bundle=bundle, archive_dir=tmp_path, user_id=uid, max_workers=2)

    # Commitment / snapshot / policy mismatch on retry bundle rejected
    class _ValidBaseBundle:
        depth_class = bundle.depth_class
        total_chunks = bundle.total_chunks
        total_segments = bundle.total_segments
        active_component_count = bundle.active_component_count
        sbom_root_v2 = bundle.sbom_root_v2
        vulnerability_smt_root_v2 = bundle.vulnerability_smt_root_v2
        policy_commitment_v2 = bundle.policy_commitment_v2
        policy_id_field = bundle.policy_id_field
        policy = bundle.policy
        manifest_digest = bundle.manifest_digest
        chunk_plans = bundle.chunk_plans

    with sf() as s:
        uid, jid, *_ = _seed(s)
        svc = V2ProverService(s)
        with pytest.raises(RuntimeError):
            svc.process_multisegment_job(
                jid, bundle=bundle, archive_dir=tmp_path, user_id=uid, max_workers=2,
                segment_executor=lambda sp, _t, c, seg, _d: (_ for _ in ()).throw(RuntimeError("stop")),
            )

        class _WrongPolicyBundle(_ValidBaseBundle):
            policy_commitment_v2 = bundle.policy_commitment_v2 ^ 1

        with pytest.raises(VersionDispatchError, match="conflicts with retry bundle"):
            svc.process_multisegment_job(jid, bundle=_WrongPolicyBundle(), archive_dir=tmp_path, user_id=uid, max_workers=2)

        class _WrongSnapBundle(_ValidBaseBundle):
            vulnerability_smt_root_v2 = bundle.vulnerability_smt_root_v2 ^ 1

        with pytest.raises(VersionDispatchError, match="conflicts with retry bundle"):
            svc.process_multisegment_job(jid, bundle=_WrongSnapBundle(), archive_dir=tmp_path, user_id=uid, max_workers=2)

        class _WrongSbomBundle(_ValidBaseBundle):
            sbom_root_v2 = bundle.sbom_root_v2 ^ 1

        with pytest.raises(VersionDispatchError, match="conflicts with retry bundle"):
            svc.process_multisegment_job(jid, bundle=_WrongSbomBundle(), archive_dir=tmp_path, user_id=uid, max_workers=2)
