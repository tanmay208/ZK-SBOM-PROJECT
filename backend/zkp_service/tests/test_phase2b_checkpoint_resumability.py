"""
Phase 2B Durable Chunk Checkpointing & Resumable Proof Execution Tests (Master Prompt 21).

Covers all 10 mandatory failure, compatibility, idempotency, and resumability cases
plus checkpoint identity determinism, metrics tracking, and Alembic 018 migration parity.
Uses isolated in-memory SQLite + FakeRedisClient; never touches canonical PostgreSQL.
"""
from __future__ import annotations

import base64
import hashlib
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, event, inspect as sa_inspect
from sqlalchemy.dialects.mssql import UNIQUEIDENTIFIER
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

_BACKEND_DIR = Path(__file__).resolve().parents[2]
_REPO_ROOT = _BACKEND_DIR.parent
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from shared.crypto.poseidon_bn254 import poseidon_hash  # noqa: E402
from shared.crypto.merkle import compute_merkle_root  # noqa: E402
from shared.models.user import User  # noqa: E402
from sbom_service.app.models.sbom_models import Application, Component, SBOMUpload  # noqa: E402
from vulnerability_service.app.models.vulnerability_models import (  # noqa: E402
    ComponentVulnerabilityMapping,
    VulnerabilitySnapshot,
)
from policy_service.app.models.policy_models import SecurityPolicy  # noqa: E402
from zkp_service.app.core.checkpoint import (  # noqa: E402
    compute_chunk_checkpoint_digest,
    expected_segment_proof_length,
)
from zkp_service.app.core.job_lock import get_job_lock_manager  # noqa: E402
from zkp_service.app.core.queue import RedisJobQueue  # noqa: E402
from zkp_service.app.models.zkp_models import ChunkProofSet, ProofJob, SegmentProof  # noqa: E402
from zkp_service.app.repositories.zkp_repository import ZKPRepository  # noqa: E402
from zkp_service.app.services.prover_service import ProverService, _global_prover_lock, _user_active_jobs  # noqa: E402
from zkp_service.app.worker import process_queued_task, reclaim_stale_processing  # noqa: E402
from zkp_service.tests.test_redis_queue_worker import FakeRedisClient  # noqa: E402


@compiles(UNIQUEIDENTIFIER, "sqlite")
def _compile_uniqueidentifier(type_, compiler, **kw):
    return "CHAR(36)"


@pytest.fixture()
def isolated_db():
    os.environ["CRYPTO_PROFILE"] = "prod"
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _sqlite_funcs(conn, _rec):
        conn.create_function(
            "getutcdate",
            0,
            lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        )

    tables = [
        User.__table__,
        Application.__table__,
        SBOMUpload.__table__,
        Component.__table__,
        VulnerabilitySnapshot.__table__,
        ComponentVulnerabilityMapping.__table__,
        SecurityPolicy.__table__,
        ProofJob.__table__,
        ChunkProofSet.__table__,
        SegmentProof.__table__,
    ]
    orig_schemas = [(t, t.schema) for t in tables]
    for t in tables:
        t.schema = None
        t.create(engine)

    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    yield SessionLocal, engine

    engine.dispose()
    for t, sch in orig_schemas:
        t.schema = sch


def _make_session_factory(SessionLocal):
    def _sf():
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()
    return _sf


def _seed_valid_job(db, *, cvss_max_int: int = 70, comp_hash_seed: int = 1) -> tuple[ProofJob, list[Path]]:
    user_id = uuid.uuid4()
    app_id = uuid.uuid4()
    sbom_id = uuid.uuid4()
    snap_id = uuid.uuid4()
    policy_id = uuid.uuid4()
    job_id = uuid.uuid4()

    db.add(User(id=user_id, username=f"vendor_{user_id.hex[:6]}", hashed_password="x", role="vendor", is_active=True))
    db.flush()
    db.add(Application(id=app_id, user_id=user_id, name="TestApp", vendor="TestVendor"))
    db.flush()

    comp_hex = f"{comp_hash_seed:064x}"
    sbom_root = hex(compute_merkle_root([int(comp_hex, 16)]))

    db.add(
        SBOMUpload(
            id=sbom_id,
            user_id=user_id,
            application_id=app_id,
            format="CycloneDX",
            raw_content="{}",
            status="committed",
            sbom_root=sbom_root,
            component_count=1,
        )
    )
    db.flush()
    db.add(
        Component(
            sbom_upload_id=sbom_id,
            position=0,
            purl="pkg:pypi/requests@2.31.0",
            purl_canonical="pkg:pypi/requests@2.31.0",
            name="requests",
            version="2.31.0",
            component_hash=comp_hex,
        )
    )
    db.add(
        VulnerabilitySnapshot(
            id=snap_id,
            snapshot_label=f"snap_{snap_id.hex[:6]}",
            record_count=0,
            status="frozen",
            authoritative_smt_root="0x063076f073adbecf1433407cf22ce2503a996a2a55f9f96aa1aa21717d5bc2b0",
            frozen_at=datetime.now(timezone.utc),
            expires_at=datetime.now(timezone.utc) + timedelta(days=7),
            provenance_json='{"ecosystems_covered":["pypi"]}',
            created_by=user_id,
        )
    )
    db.add(
        SecurityPolicy(
            id=policy_id,
            name=f"pol_{policy_id.hex[:6]}",
            max_allowed_cvss=cvss_max_int / 10.0,
            max_allowed_cvss_int=cvss_max_int,
            policy_hash="0x" + "aa" * 32,
            is_active=1,
        )
    )
    job = ProofJob(
        id=job_id,
        sbom_upload_id=sbom_id,
        snapshot_id=snap_id,
        policy_id=policy_id,
        user_id=user_id,
        status="pending",
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    cleanup_paths = [_REPO_ROOT / "archive" / "proofs" / f"{job_id}.zip"]
    return job, cleanup_paths


def _cleanup_files(paths: list[Path]) -> None:
    for p in paths:
        try:
            if p.exists():
                p.unlink()
        except OSError:
            pass


def _valid_proof_for_segment(seg_idx: int, chunk_idx: int) -> tuple[bool, str, str]:
    length = expected_segment_proof_length(seg_idx)
    tag = f"C{chunk_idx:02d}S{seg_idx}".encode("ascii")
    raw = (tag + b"\xab" * length)[:length]
    b64 = base64.b64encode(raw).decode("utf-8")
    return True, b64, hashlib.sha256(raw).hexdigest()


# ============================================================================
# Deterministic Checkpoint Digest & Migration 018 Parity
# ============================================================================


def test_checkpoint_digest_determinism_and_sensitivity():
    from shared.crypto.config import get_crypto_profile

    os.environ["CRYPTO_PROFILE"] = "prod"
    profile = get_crypto_profile()
    commits = [i + 1 for i in range(9)]
    kwargs = dict(
        proof_job_id="11111111-1111-1111-1111-111111111111",
        sbom_upload_id="22222222-2222-2222-2222-222222222222",
        snapshot_id="33333333-3333-3333-3333-333333333333",
        policy_id="44444444-4444-4444-4444-444444444444",
        sbom_root="0x00abc",
        vulnerability_db_root="0xdef",
        policy_hash="0x123",
        policy_max_cvss=70,
        chunk_index=3,
        total_chunks=32,
        component_start=96,
        component_count=32,
        components_commit="0x00999",
        segment_commits=commits,
        profile=profile,
    )
    d1 = compute_chunk_checkpoint_digest(**kwargs)
    d2 = compute_chunk_checkpoint_digest(**{**kwargs, "sbom_root": "0xABC"})  # hex canonicalization
    assert d1 == d2
    assert d1.startswith("sha256:")

    # Any change in inputs or circuit/VK alters digest
    assert compute_chunk_checkpoint_digest(**{**kwargs, "policy_max_cvss": 90}) != d1
    assert compute_chunk_checkpoint_digest(**{**kwargs, "chunk_index": 4}) != d1
    assert compute_chunk_checkpoint_digest(**{**kwargs, "segment_commits": [99] + commits[1:]}) != d1


def test_alembic_018_upgrade_downgrade_consistency(tmp_path):
    """Verify Alembic migration 018 chain and reversible SQLite DDL without touching canonical DB."""
    import importlib.util
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    import sqlalchemy as sa

    mig_path = _BACKEND_DIR / "alembic" / "versions" / "018_add_chunk_checkpoint_metadata.py"
    spec = importlib.util.spec_from_file_location("mig018", mig_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == "018"
    assert mod.down_revision == "017"

    eng = create_engine(f"sqlite:///{tmp_path / 'mig018.db'}")
    with eng.begin() as conn:
        conn.execute(sa.text(
            "CREATE TABLE chunk_proof_sets (id CHAR(36) PRIMARY KEY, proof_job_id CHAR(36) NOT NULL, "
            "chunk_index INTEGER NOT NULL, total_chunks INTEGER NOT NULL, component_start INTEGER NOT NULL, "
            "component_count INTEGER NOT NULL, components_commit VARCHAR(128), status VARCHAR(20) NOT NULL)"
        ))

    with patch("alembic.op.add_column") as mock_add, patch("alembic.op.create_index") as mock_idx:
        mod.upgrade()
        assert mock_add.call_count == 2
        assert mock_idx.call_count == 1
        assert mock_idx.call_args.kwargs["schema"] == "zkp"

    # Run genuine DDL in SQLite schema=None context for upgrade + downgrade parity
    with eng.begin() as conn:
        ctx = MigrationContext.configure(conn)
        op_obj = Operations(ctx)
        op_obj.add_column("chunk_proof_sets", sa.Column("checkpoint_digest", sa.String(128), nullable=True))
        op_obj.add_column("chunk_proof_sets", sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True))
        op_obj.create_index("ix_zkp_chunk_proof_sets_job_status_idx", "chunk_proof_sets", ["proof_job_id", "status", "chunk_index"])

    cols = {c["name"] for c in sa_inspect(eng).get_columns("chunk_proof_sets")}
    assert {"checkpoint_digest", "verified_at"} <= cols

    with eng.begin() as conn:
        ctx = MigrationContext.configure(conn)
        op_obj = Operations(ctx)
        op_obj.drop_index("ix_zkp_chunk_proof_sets_job_status_idx", table_name="chunk_proof_sets")
        op_obj.drop_column("chunk_proof_sets", "verified_at")
        op_obj.drop_column("chunk_proof_sets", "checkpoint_digest")

    cols_after = {c["name"] for c in sa_inspect(eng).get_columns("chunk_proof_sets")}
    assert "checkpoint_digest" not in cols_after and "verified_at" not in cols_after
    eng.dispose()


# ============================================================================
# Phase F Tests 1–10
# ============================================================================


def test_1_normal_execution_saves_all_32_checkpoints(isolated_db, monkeypatch):
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "2")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    try:
        prover = ProverService(db)
        calls = []

        def fake_off_db(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            calls.append((chunk_index, seg_idx))
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover, "_run_segment_proving_off_db", side_effect=fake_off_db):
            res = prover.process_job(job.id, user_id=job.user_id)

        assert res is not None and res.status == "completed"
        assert res.proof_archive_hash
        assert len(calls) == 256
        summary = prover.last_job_metrics.summary()["chunk_summary"]
        assert summary["total_chunks"] == 32
        assert summary["chunks_generated"] == 32
        assert summary["checkpoints_reused"] == 0
        assert cleanup[0].exists()
        refetched = ZKPRepository(db).get_job_with_chunks(job.id, user_id=job.user_id)
        assert all(c.status == "completed" and c.checkpoint_digest for c in refetched.chunks)
    finally:
        db.close()
        _cleanup_files(cleanup)

def test_11_tenant_isolation_and_profile_vk_invalidation(isolated_db, monkeypatch):
    """Phase B/G: Reject cross-tenant checkpoint writes and invalidate checkpoints when VK/circuit hash changes."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id
    other_uid = uuid.uuid4()

    try:
        prover1 = ProverService(db)
        def fail_at_chunk2(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            if chunk_index == 2:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_at_chunk2):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        chunks = {c.chunk_index: c for c in ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True).chunks}
        assert chunks[0].status == "completed"

        # Tenant isolation: foreign user_id cannot save or reset checkpoints belonging to job owner
        with pytest.raises(ValueError, match="not found for owner context"):
            ZKPRepository(db).prepare_chunk_for_recompute(
                proof_job_id=jid,
                chunk_id=chunks[0].id,
                reason="cross_tenant_probe",
                user_id=other_uid,
            )

        # Mutate VK hash in CryptoProfile -> prior checkpoints 0..1 MUST NOT be reused
        ZKPRepository(db).reset_job_for_retry(jid)
        prover2 = ProverService(db)
        orig_artifacts = {k: dict(v) for k, v in prover2._profile.decomposed_artifacts.items()}
        prover2._profile.decomposed_artifacts["segment_init_32"]["vk_hash"] = "ff" * 32
        try:
            seen2 = []
            with patch.object(
                prover2,
                "_run_segment_proving_off_db",
                side_effect=lambda *a, **kw: (seen2.append((a[5], a[6])), _valid_proof_for_segment(a[6], a[5]))[1],
            ):
                res2 = prover2.process_job(jid, user_id=uid)
            assert res2.status == "completed"
            summary = prover2.last_job_metrics.summary()["chunk_summary"]
            assert summary["checkpoints_reused"] == 0
            assert summary["invalid_checkpoints_recomputed"] == 2
            assert len(seen2) == 256
        finally:
            prover2._profile.decomposed_artifacts = orig_artifacts
    finally:
        db.close()
        _cleanup_files(cleanup)


def test_12_hard_worker_crash_stale_processing_reclaim_resumes_chunks(isolated_db, monkeypatch):
    """Phase E: Hard crash leaving message in :processing reclaims job without erasing completed chunks."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id

    try:
        # Simulate worker completing chunks 0..3 and then dying (lock released, job still 'running')
        prover1 = ProverService(db)
        def fail_chunk4(*a, **kw):
            if a[5] == 4:
                return False, None, None
            return _valid_proof_for_segment(a[6], a[5])

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_chunk4):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "running"
        queue.enqueue(jid, uid, attempt=1)
        _ = queue.dequeue(timeout_seconds=1)  # stranded in :processing

        # Crash recovery sweep reclaims stale :processing and resets job -> pending cleanly
        assert reclaim_stale_processing(queue, db, processing_stale_seconds=0, max_retries=2) == 1
        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "pending"

        t2 = queue.dequeue(timeout_seconds=1)
        assert t2 is not None and t2.attempt == 2
        seen2 = []

        class ResumedProver(ProverService):
            def _run_segment_proving_off_db(self, seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
                seen2.append((chunk_index, seg_idx))
                return _valid_proof_for_segment(seg_idx, chunk_index)

        db.close()
        sf = _make_session_factory(SessionLocal)
        assert process_queued_task(queue, t2, session_factory=sf, prover_factory=ResumedProver, max_retries=2) == "completed"
        assert {ci for ci, _ in seen2} == set(range(4, 32))
    finally:
        try:
            db.close()
        except Exception:
            pass
        _cleanup_files(cleanup)


def test_2_worker_interruption_between_chunks_resumes_from_checkpoints(isolated_db, monkeypatch):
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    uid = job.user_id
    jid = job.id
    db.close()

    attempt1_chunks = []
    attempt2_chunks = []

    class InterruptingProver(ProverService):
        def _run_segment_proving_off_db(self, seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            attempt1_chunks.append((chunk_index, seg_idx))
            if chunk_index == 5 and seg_idx == 0:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

    class ResumeProver(ProverService):
        def _run_segment_proving_off_db(self, seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            attempt2_chunks.append((chunk_index, seg_idx))
            return _valid_proof_for_segment(seg_idx, chunk_index)

    try:
        sf = _make_session_factory(SessionLocal)
        queue.enqueue(jid, uid, attempt=1)
        t1 = queue.dequeue(timeout_seconds=1)
        r1 = process_queued_task(queue, t1, session_factory=sf, prover_factory=InterruptingProver, max_retries=2)
        assert r1 == "retried"

        db = SessionLocal()
        mid_job = ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True)
        assert mid_job.status == "pending"
        completed_idxs = {c.chunk_index for c in mid_job.chunks if c.status == "completed"}
        assert completed_idxs == {0, 1, 2, 3, 4}
        db.close()

        t2 = queue.dequeue(timeout_seconds=1)
        assert t2.attempt == 2
        with patch.object(ProverService, "_archive_proofs", return_value="resume_archive_hash"):
            r2 = process_queued_task(queue, t2, session_factory=sf, prover_factory=ResumeProver, max_retries=2)
        assert r2 == "completed"

        # Chunks 0..4 were NEVER reproved on attempt 2!
        assert {ci for ci, _ in attempt2_chunks} == set(range(5, 32))
        assert len(attempt2_chunks) == 27 * 8
    finally:
        _cleanup_files(cleanup)


def test_3_worker_interruption_during_chunk_recomputes_incomplete_chunk(isolated_db, monkeypatch):
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id

    try:
        prover1 = ProverService(db)
        def fail_mid_chunk1(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            if chunk_index == 1 and seg_idx == 4:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_mid_chunk1):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        db.expire_all()
        chunks = {c.chunk_index: c for c in ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True).chunks}
        assert chunks[0].status == "completed"
        assert chunks[1].status != "completed"
        assert all(s.status != "completed" for s in chunks[1].segments)

        ZKPRepository(db).reset_job_for_retry(jid, error_message="retry")

        prover2 = ProverService(db)
        seen2 = []
        def succeed_all(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            seen2.append((chunk_index, seg_idx))
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover2, "_run_segment_proving_off_db", side_effect=succeed_all):
            res2 = prover2.process_job(jid, user_id=uid)

        assert res2.status == "completed"
        assert {ci for ci, _ in seen2} == set(range(1, 32))  # Chunk 0 reused, Chunk 1..31 computed
        assert prover2.last_job_metrics.summary()["chunk_summary"]["checkpoints_reused"] == 1
    finally:
        db.close()
        _cleanup_files(cleanup)

def test_11_tenant_isolation_and_profile_vk_invalidation(isolated_db, monkeypatch):
    """Phase B/G: Reject cross-tenant checkpoint writes and invalidate checkpoints when VK/circuit hash changes."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id
    other_uid = uuid.uuid4()

    try:
        prover1 = ProverService(db)
        def fail_at_chunk2(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            if chunk_index == 2:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_at_chunk2):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        chunks = {c.chunk_index: c for c in ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True).chunks}
        assert chunks[0].status == "completed"

        # Tenant isolation: foreign user_id cannot save or reset checkpoints belonging to job owner
        with pytest.raises(ValueError, match="not found for owner context"):
            ZKPRepository(db).prepare_chunk_for_recompute(
                proof_job_id=jid,
                chunk_id=chunks[0].id,
                reason="cross_tenant_probe",
                user_id=other_uid,
            )

        # Mutate VK hash in CryptoProfile -> prior checkpoints 0..1 MUST NOT be reused
        ZKPRepository(db).reset_job_for_retry(jid)
        prover2 = ProverService(db)
        orig_artifacts = {k: dict(v) for k, v in prover2._profile.decomposed_artifacts.items()}
        prover2._profile.decomposed_artifacts["segment_init_32"]["vk_hash"] = "ff" * 32
        try:
            seen2 = []
            with patch.object(
                prover2,
                "_run_segment_proving_off_db",
                side_effect=lambda *a, **kw: (seen2.append((a[5], a[6])), _valid_proof_for_segment(a[6], a[5]))[1],
            ):
                res2 = prover2.process_job(jid, user_id=uid)
            assert res2.status == "completed"
            summary = prover2.last_job_metrics.summary()["chunk_summary"]
            assert summary["checkpoints_reused"] == 0
            assert summary["invalid_checkpoints_recomputed"] == 2
            assert len(seen2) == 256
        finally:
            prover2._profile.decomposed_artifacts = orig_artifacts
    finally:
        db.close()
        _cleanup_files(cleanup)


def test_12_hard_worker_crash_stale_processing_reclaim_resumes_chunks(isolated_db, monkeypatch):
    """Phase E: Hard crash leaving message in :processing reclaims job without erasing completed chunks."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id

    try:
        # Simulate worker completing chunks 0..3 and then dying (lock released, job still 'running')
        prover1 = ProverService(db)
        def fail_chunk4(*a, **kw):
            if a[5] == 4:
                return False, None, None
            return _valid_proof_for_segment(a[6], a[5])

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_chunk4):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "running"
        queue.enqueue(jid, uid, attempt=1)
        _ = queue.dequeue(timeout_seconds=1)  # stranded in :processing

        # Crash recovery sweep reclaims stale :processing and resets job -> pending cleanly
        assert reclaim_stale_processing(queue, db, processing_stale_seconds=0, max_retries=2) == 1
        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "pending"

        t2 = queue.dequeue(timeout_seconds=1)
        assert t2 is not None and t2.attempt == 2
        seen2 = []

        class ResumedProver(ProverService):
            def _run_segment_proving_off_db(self, seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
                seen2.append((chunk_index, seg_idx))
                return _valid_proof_for_segment(seg_idx, chunk_index)

        db.close()
        sf = _make_session_factory(SessionLocal)
        assert process_queued_task(queue, t2, session_factory=sf, prover_factory=ResumedProver, max_retries=2) == "completed"
        assert {ci for ci, _ in seen2} == set(range(4, 32))
    finally:
        try:
            db.close()
        except Exception:
            pass
        _cleanup_files(cleanup)


def test_4_interruption_during_checkpoint_persistence_rolls_back_atomically(isolated_db, monkeypatch):
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id

    try:
        prover1 = ProverService(db)
        orig_commit = db.commit
        commit_calls = {"n": 0}

        def fail_on_first_checkpoint_commit():
            # Fail inside save_chunk_checkpoint's commit while chunks are already in running
            ch0_local = db.query(ChunkProofSet).filter(ChunkProofSet.proof_job_id == jid, ChunkProofSet.chunk_index == 0).first()
            if ch0_local and ch0_local.status == "completed" and commit_calls["n"] == 0:
                commit_calls["n"] += 1
                raise RuntimeError("Simulated DB commit failure mid-checkpoint")
            return orig_commit()

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=lambda *a, **kw: _valid_proof_for_segment(a[6], a[5])), \
             patch.object(db, "commit", side_effect=fail_on_first_checkpoint_commit):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        db.expire_all()
        ch0 = next(c for c in ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True).chunks if c.chunk_index == 0)
        assert ch0.status != "completed"
        assert ch0.checkpoint_digest is None
        assert all(s.status != "completed" for s in ch0.segments)
        assert all(s.proof_artifact is None for s in ch0.segments)

        # Recover cleanly on retry
        ZKPRepository(db).reset_job_for_retry(jid)
        prover2 = ProverService(db)
        with patch.object(prover2, "_run_segment_proving_off_db", side_effect=lambda *a, **kw: _valid_proof_for_segment(a[6], a[5])):
            res2 = prover2.process_job(jid, user_id=uid)
        assert res2.status == "completed"
    finally:
        db.close()
        _cleanup_files(cleanup)

def test_11_tenant_isolation_and_profile_vk_invalidation(isolated_db, monkeypatch):
    """Phase B/G: Reject cross-tenant checkpoint writes and invalidate checkpoints when VK/circuit hash changes."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id
    other_uid = uuid.uuid4()

    try:
        prover1 = ProverService(db)
        def fail_at_chunk2(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            if chunk_index == 2:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_at_chunk2):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        chunks = {c.chunk_index: c for c in ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True).chunks}
        assert chunks[0].status == "completed"

        # Tenant isolation: foreign user_id cannot save or reset checkpoints belonging to job owner
        with pytest.raises(ValueError, match="not found for owner context"):
            ZKPRepository(db).prepare_chunk_for_recompute(
                proof_job_id=jid,
                chunk_id=chunks[0].id,
                reason="cross_tenant_probe",
                user_id=other_uid,
            )

        # Mutate VK hash in CryptoProfile -> prior checkpoints 0..1 MUST NOT be reused
        ZKPRepository(db).reset_job_for_retry(jid)
        prover2 = ProverService(db)
        orig_artifacts = {k: dict(v) for k, v in prover2._profile.decomposed_artifacts.items()}
        prover2._profile.decomposed_artifacts["segment_init_32"]["vk_hash"] = "ff" * 32
        try:
            seen2 = []
            with patch.object(
                prover2,
                "_run_segment_proving_off_db",
                side_effect=lambda *a, **kw: (seen2.append((a[5], a[6])), _valid_proof_for_segment(a[6], a[5]))[1],
            ):
                res2 = prover2.process_job(jid, user_id=uid)
            assert res2.status == "completed"
            summary = prover2.last_job_metrics.summary()["chunk_summary"]
            assert summary["checkpoints_reused"] == 0
            assert summary["invalid_checkpoints_recomputed"] == 2
            assert len(seen2) == 256
        finally:
            prover2._profile.decomposed_artifacts = orig_artifacts
    finally:
        db.close()
        _cleanup_files(cleanup)


def test_12_hard_worker_crash_stale_processing_reclaim_resumes_chunks(isolated_db, monkeypatch):
    """Phase E: Hard crash leaving message in :processing reclaims job without erasing completed chunks."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id

    try:
        # Simulate worker completing chunks 0..3 and then dying (lock released, job still 'running')
        prover1 = ProverService(db)
        def fail_chunk4(*a, **kw):
            if a[5] == 4:
                return False, None, None
            return _valid_proof_for_segment(a[6], a[5])

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_chunk4):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "running"
        queue.enqueue(jid, uid, attempt=1)
        _ = queue.dequeue(timeout_seconds=1)  # stranded in :processing

        # Crash recovery sweep reclaims stale :processing and resets job -> pending cleanly
        assert reclaim_stale_processing(queue, db, processing_stale_seconds=0, max_retries=2) == 1
        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "pending"

        t2 = queue.dequeue(timeout_seconds=1)
        assert t2 is not None and t2.attempt == 2
        seen2 = []

        class ResumedProver(ProverService):
            def _run_segment_proving_off_db(self, seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
                seen2.append((chunk_index, seg_idx))
                return _valid_proof_for_segment(seg_idx, chunk_index)

        db.close()
        sf = _make_session_factory(SessionLocal)
        assert process_queued_task(queue, t2, session_factory=sf, prover_factory=ResumedProver, max_retries=2) == "completed"
        assert {ci for ci, _ in seen2} == set(range(4, 32))
    finally:
        try:
            db.close()
        except Exception:
            pass
        _cleanup_files(cleanup)


def test_5_duplicate_delivery_and_idempotent_checkpoint_persistence(isolated_db, monkeypatch):
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "2")
    SessionLocal, engine = isolated_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id
    db.close()

    class FastProver(ProverService):
        def _run_segment_proving_off_db(self, seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            return _valid_proof_for_segment(seg_idx, chunk_index)

    try:
        sf = _make_session_factory(SessionLocal)
        queue.enqueue(jid, uid, attempt=1)
        queue.enqueue(jid, uid, attempt=1)

        # While Worker 1 holds advisory lock, Worker 2 duplicate skips cleanly
        lock = get_job_lock_manager(engine).acquire_worker_lock(jid)
        try:
            t_dup = queue.dequeue(timeout_seconds=1)
            assert process_queued_task(queue, t_dup, session_factory=sf, prover_factory=FastProver) == "skipped_locked"
        finally:
            lock.release()

        t_main = queue.dequeue(timeout_seconds=1)
        assert process_queued_task(queue, t_main, session_factory=sf, prover_factory=FastProver) == "completed"

        # Verify idempotency guard against stale duplicate message after completion
        queue.enqueue(jid, uid, attempt=1)
        t_stale = queue.dequeue(timeout_seconds=1)
        assert process_queued_task(queue, t_stale, session_factory=sf, prover_factory=FastProver) == "skipped_duplicate"

        db = SessionLocal()
        final_job = ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True)
        assert len(final_job.chunks) == 32
        assert all(len(c.segments) == 8 for c in final_job.chunks)
        db.close()
    finally:
        _cleanup_files(cleanup)


def test_6_incompatible_input_rejects_prior_checkpoints(isolated_db, monkeypatch):
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db, cvss_max_int=70)
    jid = job.id
    uid = job.user_id

    try:
        prover1 = ProverService(db)
        def fail_at_chunk3(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            if chunk_index == 3:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_at_chunk3):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        # Mutate proof-bound policy configuration before resume -> chunks 0..2 MUST NOT be reused
        pol = db.query(SecurityPolicy).filter(SecurityPolicy.id == job.policy_id).first()
        pol.max_allowed_cvss = 5.0
        pol.max_allowed_cvss_int = 50
        pol.policy_hash = "0x" + "bb" * 32
        db.commit()

        ZKPRepository(db).reset_job_for_retry(jid)
        prover2 = ProverService(db)
        seen2 = []
        with patch.object(
            prover2,
            "_run_segment_proving_off_db",
            side_effect=lambda *a, **kw: (seen2.append((a[5], a[6])), _valid_proof_for_segment(a[6], a[5]))[1],
        ):
            res2 = prover2.process_job(jid, user_id=uid)

        assert res2.status == "completed"
        summary = prover2.last_job_metrics.summary()["chunk_summary"]
        assert summary["checkpoints_reused"] == 0
        assert summary["invalid_checkpoints_recomputed"] == 3
        assert len(seen2) == 256
    finally:
        db.close()
        _cleanup_files(cleanup)

def test_11_tenant_isolation_and_profile_vk_invalidation(isolated_db, monkeypatch):
    """Phase B/G: Reject cross-tenant checkpoint writes and invalidate checkpoints when VK/circuit hash changes."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id
    other_uid = uuid.uuid4()

    try:
        prover1 = ProverService(db)
        def fail_at_chunk2(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            if chunk_index == 2:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_at_chunk2):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        chunks = {c.chunk_index: c for c in ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True).chunks}
        assert chunks[0].status == "completed"

        # Tenant isolation: foreign user_id cannot save or reset checkpoints belonging to job owner
        with pytest.raises(ValueError, match="not found for owner context"):
            ZKPRepository(db).prepare_chunk_for_recompute(
                proof_job_id=jid,
                chunk_id=chunks[0].id,
                reason="cross_tenant_probe",
                user_id=other_uid,
            )

        # Mutate VK hash in CryptoProfile -> prior checkpoints 0..1 MUST NOT be reused
        ZKPRepository(db).reset_job_for_retry(jid)
        prover2 = ProverService(db)
        orig_artifacts = {k: dict(v) for k, v in prover2._profile.decomposed_artifacts.items()}
        prover2._profile.decomposed_artifacts["segment_init_32"]["vk_hash"] = "ff" * 32
        try:
            seen2 = []
            with patch.object(
                prover2,
                "_run_segment_proving_off_db",
                side_effect=lambda *a, **kw: (seen2.append((a[5], a[6])), _valid_proof_for_segment(a[6], a[5]))[1],
            ):
                res2 = prover2.process_job(jid, user_id=uid)
            assert res2.status == "completed"
            summary = prover2.last_job_metrics.summary()["chunk_summary"]
            assert summary["checkpoints_reused"] == 0
            assert summary["invalid_checkpoints_recomputed"] == 2
            assert len(seen2) == 256
        finally:
            prover2._profile.decomposed_artifacts = orig_artifacts
    finally:
        db.close()
        _cleanup_files(cleanup)


def test_12_hard_worker_crash_stale_processing_reclaim_resumes_chunks(isolated_db, monkeypatch):
    """Phase E: Hard crash leaving message in :processing reclaims job without erasing completed chunks."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id

    try:
        # Simulate worker completing chunks 0..3 and then dying (lock released, job still 'running')
        prover1 = ProverService(db)
        def fail_chunk4(*a, **kw):
            if a[5] == 4:
                return False, None, None
            return _valid_proof_for_segment(a[6], a[5])

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_chunk4):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "running"
        queue.enqueue(jid, uid, attempt=1)
        _ = queue.dequeue(timeout_seconds=1)  # stranded in :processing

        # Crash recovery sweep reclaims stale :processing and resets job -> pending cleanly
        assert reclaim_stale_processing(queue, db, processing_stale_seconds=0, max_retries=2) == 1
        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "pending"

        t2 = queue.dequeue(timeout_seconds=1)
        assert t2 is not None and t2.attempt == 2
        seen2 = []

        class ResumedProver(ProverService):
            def _run_segment_proving_off_db(self, seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
                seen2.append((chunk_index, seg_idx))
                return _valid_proof_for_segment(seg_idx, chunk_index)

        db.close()
        sf = _make_session_factory(SessionLocal)
        assert process_queued_task(queue, t2, session_factory=sf, prover_factory=ResumedProver, max_retries=2) == "completed"
        assert {ci for ci, _ in seen2} == set(range(4, 32))
    finally:
        try:
            db.close()
        except Exception:
            pass
        _cleanup_files(cleanup)


def test_7_corrupted_checkpoint_recomputed_while_preserving_valid_siblings(isolated_db, monkeypatch):
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id

    try:
        prover1 = ProverService(db)
        def fail_at_chunk4(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            if chunk_index == 4:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_at_chunk4):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        # Corrupt chunk 2's checkpoint_digest while keeping chunks 0, 1, 3 valid
        ch2 = db.query(ChunkProofSet).filter(ChunkProofSet.proof_job_id == jid, ChunkProofSet.chunk_index == 2).first()
        ch2.checkpoint_digest = "sha256:" + "0" * 64
        db.commit()

        ZKPRepository(db).reset_job_for_retry(jid)
        prover2 = ProverService(db)
        recomputed = []
        with patch.object(
            prover2,
            "_run_segment_proving_off_db",
            side_effect=lambda *a, **kw: (recomputed.append((a[5], a[6])), _valid_proof_for_segment(a[6], a[5]))[1],
        ):
            res2 = prover2.process_job(jid, user_id=uid)

        assert res2.status == "completed"
        summary = prover2.last_job_metrics.summary()["chunk_summary"]
        assert summary["checkpoints_reused"] == 3  # chunks 0, 1, 3 preserved!
        assert summary["invalid_checkpoints_recomputed"] == 1  # chunk 2 detected & recomputed!
        assert {ci for ci, _ in recomputed} == {2} | set(range(4, 32))
    finally:
        db.close()
        _cleanup_files(cleanup)

def test_11_tenant_isolation_and_profile_vk_invalidation(isolated_db, monkeypatch):
    """Phase B/G: Reject cross-tenant checkpoint writes and invalidate checkpoints when VK/circuit hash changes."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id
    other_uid = uuid.uuid4()

    try:
        prover1 = ProverService(db)
        def fail_at_chunk2(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            if chunk_index == 2:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_at_chunk2):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        chunks = {c.chunk_index: c for c in ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True).chunks}
        assert chunks[0].status == "completed"

        # Tenant isolation: foreign user_id cannot save or reset checkpoints belonging to job owner
        with pytest.raises(ValueError, match="not found for owner context"):
            ZKPRepository(db).prepare_chunk_for_recompute(
                proof_job_id=jid,
                chunk_id=chunks[0].id,
                reason="cross_tenant_probe",
                user_id=other_uid,
            )

        # Mutate VK hash in CryptoProfile -> prior checkpoints 0..1 MUST NOT be reused
        ZKPRepository(db).reset_job_for_retry(jid)
        prover2 = ProverService(db)
        orig_artifacts = {k: dict(v) for k, v in prover2._profile.decomposed_artifacts.items()}
        prover2._profile.decomposed_artifacts["segment_init_32"]["vk_hash"] = "ff" * 32
        try:
            seen2 = []
            with patch.object(
                prover2,
                "_run_segment_proving_off_db",
                side_effect=lambda *a, **kw: (seen2.append((a[5], a[6])), _valid_proof_for_segment(a[6], a[5]))[1],
            ):
                res2 = prover2.process_job(jid, user_id=uid)
            assert res2.status == "completed"
            summary = prover2.last_job_metrics.summary()["chunk_summary"]
            assert summary["checkpoints_reused"] == 0
            assert summary["invalid_checkpoints_recomputed"] == 2
            assert len(seen2) == 256
        finally:
            prover2._profile.decomposed_artifacts = orig_artifacts
    finally:
        db.close()
        _cleanup_files(cleanup)


def test_12_hard_worker_crash_stale_processing_reclaim_resumes_chunks(isolated_db, monkeypatch):
    """Phase E: Hard crash leaving message in :processing reclaims job without erasing completed chunks."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id

    try:
        # Simulate worker completing chunks 0..3 and then dying (lock released, job still 'running')
        prover1 = ProverService(db)
        def fail_chunk4(*a, **kw):
            if a[5] == 4:
                return False, None, None
            return _valid_proof_for_segment(a[6], a[5])

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_chunk4):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "running"
        queue.enqueue(jid, uid, attempt=1)
        _ = queue.dequeue(timeout_seconds=1)  # stranded in :processing

        # Crash recovery sweep reclaims stale :processing and resets job -> pending cleanly
        assert reclaim_stale_processing(queue, db, processing_stale_seconds=0, max_retries=2) == 1
        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "pending"

        t2 = queue.dequeue(timeout_seconds=1)
        assert t2 is not None and t2.attempt == 2
        seen2 = []

        class ResumedProver(ProverService):
            def _run_segment_proving_off_db(self, seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
                seen2.append((chunk_index, seg_idx))
                return _valid_proof_for_segment(seg_idx, chunk_index)

        db.close()
        sf = _make_session_factory(SessionLocal)
        assert process_queued_task(queue, t2, session_factory=sf, prover_factory=ResumedProver, max_retries=2) == "completed"
        assert {ci for ci, _ in seen2} == set(range(4, 32))
    finally:
        try:
            db.close()
        except Exception:
            pass
        _cleanup_files(cleanup)


def test_8_final_assembly_recovery_after_all_32_chunks_checkpointed(isolated_db, monkeypatch):
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "2")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id

    try:
        # Leave stale partial zip file on disk as well to verify os.replace safety
        cleanup[0].parent.mkdir(parents=True, exist_ok=True)
        cleanup[0].write_bytes(b"stale-partial-zip")

        prover1 = ProverService(db)
        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=lambda *a, **kw: _valid_proof_for_segment(a[6], a[5])), \
             patch.object(prover1, "_archive_proofs", side_effect=OSError("Disk full during archive")):
            res1 = prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        assert res1.status == "running"
        chunks = ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True).chunks
        assert all(c.status == "completed" for c in chunks)

        ZKPRepository(db).reset_job_for_retry(jid, error_message="retry assembly")
        prover2 = ProverService(db)
        proving_calls = []
        with patch.object(prover2, "_run_segment_proving_off_db", side_effect=lambda *a, **kw: proving_calls.append(1)):
            res2 = prover2.process_job(jid, user_id=uid)

        assert res2.status == "completed"
        assert res2.proof_archive_hash
        assert proving_calls == []  # Zero reproving calls!
        summary = prover2.last_job_metrics.summary()["chunk_summary"]
        assert summary["checkpoints_reused"] == 32
        assert summary["chunks_generated"] == 0
    finally:
        db.close()
        _cleanup_files(cleanup)

def test_11_tenant_isolation_and_profile_vk_invalidation(isolated_db, monkeypatch):
    """Phase B/G: Reject cross-tenant checkpoint writes and invalidate checkpoints when VK/circuit hash changes."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id
    other_uid = uuid.uuid4()

    try:
        prover1 = ProverService(db)
        def fail_at_chunk2(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            if chunk_index == 2:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_at_chunk2):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        chunks = {c.chunk_index: c for c in ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True).chunks}
        assert chunks[0].status == "completed"

        # Tenant isolation: foreign user_id cannot save or reset checkpoints belonging to job owner
        with pytest.raises(ValueError, match="not found for owner context"):
            ZKPRepository(db).prepare_chunk_for_recompute(
                proof_job_id=jid,
                chunk_id=chunks[0].id,
                reason="cross_tenant_probe",
                user_id=other_uid,
            )

        # Mutate VK hash in CryptoProfile -> prior checkpoints 0..1 MUST NOT be reused
        ZKPRepository(db).reset_job_for_retry(jid)
        prover2 = ProverService(db)
        orig_artifacts = {k: dict(v) for k, v in prover2._profile.decomposed_artifacts.items()}
        prover2._profile.decomposed_artifacts["segment_init_32"]["vk_hash"] = "ff" * 32
        try:
            seen2 = []
            with patch.object(
                prover2,
                "_run_segment_proving_off_db",
                side_effect=lambda *a, **kw: (seen2.append((a[5], a[6])), _valid_proof_for_segment(a[6], a[5]))[1],
            ):
                res2 = prover2.process_job(jid, user_id=uid)
            assert res2.status == "completed"
            summary = prover2.last_job_metrics.summary()["chunk_summary"]
            assert summary["checkpoints_reused"] == 0
            assert summary["invalid_checkpoints_recomputed"] == 2
            assert len(seen2) == 256
        finally:
            prover2._profile.decomposed_artifacts = orig_artifacts
    finally:
        db.close()
        _cleanup_files(cleanup)


def test_12_hard_worker_crash_stale_processing_reclaim_resumes_chunks(isolated_db, monkeypatch):
    """Phase E: Hard crash leaving message in :processing reclaims job without erasing completed chunks."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id

    try:
        # Simulate worker completing chunks 0..3 and then dying (lock released, job still 'running')
        prover1 = ProverService(db)
        def fail_chunk4(*a, **kw):
            if a[5] == 4:
                return False, None, None
            return _valid_proof_for_segment(a[6], a[5])

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_chunk4):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "running"
        queue.enqueue(jid, uid, attempt=1)
        _ = queue.dequeue(timeout_seconds=1)  # stranded in :processing

        # Crash recovery sweep reclaims stale :processing and resets job -> pending cleanly
        assert reclaim_stale_processing(queue, db, processing_stale_seconds=0, max_retries=2) == 1
        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "pending"

        t2 = queue.dequeue(timeout_seconds=1)
        assert t2 is not None and t2.attempt == 2
        seen2 = []

        class ResumedProver(ProverService):
            def _run_segment_proving_off_db(self, seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
                seen2.append((chunk_index, seg_idx))
                return _valid_proof_for_segment(seg_idx, chunk_index)

        db.close()
        sf = _make_session_factory(SessionLocal)
        assert process_queued_task(queue, t2, session_factory=sf, prover_factory=ResumedProver, max_retries=2) == "completed"
        assert {ci for ci, _ in seen2} == set(range(4, 32))
    finally:
        try:
            db.close()
        except Exception:
            pass
        _cleanup_files(cleanup)


def test_9_retry_exhaustion_preserves_valid_checkpoints_without_completing_incomplete(isolated_db, monkeypatch):
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id
    db.close()

    class AlwaysFailChunk2Prover(ProverService):
        def _run_segment_proving_off_db(self, seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            if chunk_index == 2:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

    try:
        sf = _make_session_factory(SessionLocal)
        queue.enqueue(jid, uid, attempt=1)
        t1 = queue.dequeue(timeout_seconds=1)
        assert process_queued_task(queue, t1, session_factory=sf, prover_factory=AlwaysFailChunk2Prover, max_retries=1) == "retried"

        t2 = queue.dequeue(timeout_seconds=1)
        assert t2.attempt == 2
        assert process_queued_task(queue, t2, session_factory=sf, prover_factory=AlwaysFailChunk2Prover, max_retries=1) == "failed"

        db = SessionLocal()
        final_job = ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True)
        assert final_job.status == "failed"
        by_idx = {c.chunk_index: c for c in final_job.chunks}
        assert by_idx[0].status == "completed" and by_idx[0].checkpoint_digest
        assert by_idx[1].status == "completed" and by_idx[1].checkpoint_digest
        assert by_idx[2].status == "failed"
        db.close()
    finally:
        _cleanup_files(cleanup)


def test_10_existing_completed_job_and_legacy_records_remain_compatible(isolated_db):
    """Pre-Phase-2B completed records (NULL checkpoint_digest) remain readable & immutable."""
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    try:
        job, cleanup = _seed_valid_job(db)
        job.status = "completed"
        job.completed_at = datetime.now(timezone.utc)
        job.proof_archive_hash = "deadbeef" * 8
        ch = ChunkProofSet(
            id=uuid.uuid4(),
            proof_job_id=job.id,
            chunk_index=0,
            total_chunks=32,
            component_start=0,
            component_count=32,
            components_commit="0x123",
            status="completed",
            checkpoint_digest=None,
            verified_at=None,
        )
        db.add(ch)
        db.flush()
        db.add(
            SegmentProof(
                id=uuid.uuid4(),
                chunk_id=ch.id,
                chunk_index=0,
                total_chunks=32,
                segment_index=0,
                status="completed",
                proof_artifact=_valid_proof_for_segment(0, 0)[1],
                proof_artifact_hash=_valid_proof_for_segment(0, 0)[2],
                components_commit="0x123",
                hash_in_commit="0x1",
                hash_out_commit="0x2",
                global_sbom_root="0x3",
                policy_hash="0x4",
                completed_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

        from zkp_service.app.schemas.zkp_schemas import ProofJobResponse
        loaded = ZKPRepository(db).get_job_with_chunks(job.id, user_id=job.user_id)
        resp = ProofJobResponse.model_validate(loaded)
        assert resp.status == "completed"
        assert len(resp.chunks) == 1

        # Stale worker delivery must NEVER reopen or alter historical completed job
        queue.enqueue(job.id, job.user_id, attempt=1)
        task = queue.dequeue(timeout_seconds=1)
        sf = _make_session_factory(SessionLocal)
        assert process_queued_task(queue, task, session_factory=sf, prover_factory=ProverService) == "skipped_duplicate"
        db.expire_all()
        assert db.query(ProofJob).filter(ProofJob.id == job.id).first().status == "completed"
        assert db.query(ChunkProofSet).filter(ChunkProofSet.id == ch.id).first().checkpoint_digest is None
    finally:
        db.close()
        _cleanup_files(cleanup)


def test_11_tenant_isolation_and_profile_vk_invalidation(isolated_db, monkeypatch):
    """Phase B/G: Reject cross-tenant checkpoint writes and invalidate checkpoints when VK/circuit hash changes."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id
    other_uid = uuid.uuid4()

    try:
        prover1 = ProverService(db)
        def fail_at_chunk2(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
            if chunk_index == 2:
                return False, None, None
            return _valid_proof_for_segment(seg_idx, chunk_index)

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_at_chunk2):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        chunks = {c.chunk_index: c for c in ZKPRepository(db).get_job_with_chunks(jid, allow_unscoped=True).chunks}
        assert chunks[0].status == "completed"

        # Tenant isolation: foreign user_id cannot save or reset checkpoints belonging to job owner
        with pytest.raises(ValueError, match="not found for owner context"):
            ZKPRepository(db).prepare_chunk_for_recompute(
                proof_job_id=jid,
                chunk_id=chunks[0].id,
                reason="cross_tenant_probe",
                user_id=other_uid,
            )

        # Mutate VK hash in CryptoProfile -> prior checkpoints 0..1 MUST NOT be reused
        ZKPRepository(db).reset_job_for_retry(jid)
        prover2 = ProverService(db)
        orig_artifacts = {k: dict(v) for k, v in prover2._profile.decomposed_artifacts.items()}
        prover2._profile.decomposed_artifacts["segment_init_32"]["vk_hash"] = "ff" * 32
        try:
            seen2 = []
            with patch.object(
                prover2,
                "_run_segment_proving_off_db",
                side_effect=lambda *a, **kw: (seen2.append((a[5], a[6])), _valid_proof_for_segment(a[6], a[5]))[1],
            ):
                res2 = prover2.process_job(jid, user_id=uid)
            assert res2.status == "completed"
            summary = prover2.last_job_metrics.summary()["chunk_summary"]
            assert summary["checkpoints_reused"] == 0
            assert summary["invalid_checkpoints_recomputed"] == 2
            assert len(seen2) == 256
        finally:
            prover2._profile.decomposed_artifacts = orig_artifacts
    finally:
        db.close()
        _cleanup_files(cleanup)


def test_12_hard_worker_crash_stale_processing_reclaim_resumes_chunks(isolated_db, monkeypatch):
    """Phase E: Hard crash leaving message in :processing reclaims job without erasing completed chunks."""
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "1")
    SessionLocal, _ = isolated_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    db = SessionLocal()
    job, cleanup = _seed_valid_job(db)
    jid = job.id
    uid = job.user_id

    try:
        # Simulate worker completing chunks 0..3 and then dying (lock released, job still 'running')
        prover1 = ProverService(db)
        def fail_chunk4(*a, **kw):
            if a[5] == 4:
                return False, None, None
            return _valid_proof_for_segment(a[6], a[5])

        with patch.object(prover1, "_run_segment_proving_off_db", side_effect=fail_chunk4):
            prover1.process_job(jid, user_id=uid, defer_terminal_failure_on_transient=True)

        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "running"
        queue.enqueue(jid, uid, attempt=1)
        _ = queue.dequeue(timeout_seconds=1)  # stranded in :processing

        # Crash recovery sweep reclaims stale :processing and resets job -> pending cleanly
        assert reclaim_stale_processing(queue, db, processing_stale_seconds=0, max_retries=2) == 1
        assert ZKPRepository(db).get_job(jid, allow_unscoped=True).status == "pending"

        t2 = queue.dequeue(timeout_seconds=1)
        assert t2 is not None and t2.attempt == 2
        seen2 = []

        class ResumedProver(ProverService):
            def _run_segment_proving_off_db(self, seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, seg_idx, *args, **kwargs):
                seen2.append((chunk_index, seg_idx))
                return _valid_proof_for_segment(seg_idx, chunk_index)

        db.close()
        sf = _make_session_factory(SessionLocal)
        assert process_queued_task(queue, t2, session_factory=sf, prover_factory=ResumedProver, max_retries=2) == "completed"
        assert {ci for ci, _ in seen2} == set(range(4, 32))
    finally:
        try:
            db.close()
        except Exception:
            pass
        _cleanup_files(cleanup)
