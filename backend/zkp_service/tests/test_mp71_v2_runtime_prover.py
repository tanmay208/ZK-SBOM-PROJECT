"""MP71: Real V2 runtime prover integration & worker dispatch tests."""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from shared.crypto.version_dispatch import resolve_circuit_spec
from shared.database import Base
from zkp_service.app.core.queue import RedisJobQueue
from zkp_service.app.models.zkp_models import ProofJob
from zkp_service.app.services.v2_prover_service import (
    V2ProofResult,
    V2ProverService,
    build_v2_init_prover_toml,
    execute_v2_segment_proof_docker,
)
from zkp_service.app.worker import process_queued_task


def _build_test_queue(queue_name: str):
    """Use authenticated MP71_TEST_REDIS_URL if supplied; otherwise deterministic in-memory queue."""
    import os
    from zkp_service.app.core.queue import QueuedProofTask

    redis_url = os.getenv("MP71_TEST_REDIS_URL", "").strip()
    if redis_url:
        q = RedisJobQueue(redis_url=redis_url, queue_name=queue_name)
        return q, True

    class _InMemoryTestQueue:
        def __init__(self, name: str):
            self.queue_name = name
            self.processing_queue_name = f"{name}:processing"
            self.dead_letter_queue_name = f"{name}:dlq"
            self.claims_hash_name = f"{name}:claims"
            self._items: list[QueuedProofTask] = []
            self.acked: list[str] = []

        def enqueue(self, job_id, user_id, *, attempt=1, protocol_version="1.0", depth_class=None):
            raw = f"{job_id}:{attempt}:{protocol_version}:{depth_class}"
            self._items.append(
                QueuedProofTask(
                    job_id=job_id,
                    user_id=user_id,
                    attempt=attempt,
                    raw_payload=raw,
                    protocol_version=protocol_version,
                    depth_class=depth_class,
                )
            )

        def dequeue(self, timeout_seconds=1):
            return self._items.pop(0) if self._items else None

        def ack(self, raw_payload):
            self.acked.append(raw_payload)

        def move_to_dead_letter(self, raw_payload):
            self.acked.append(raw_payload)

    return _InMemoryTestQueue(queue_name), False


def test_mp71_v2_worker_executes_real_prover_contract_and_persists_hash(tmp_path, monkeypatch):
    """Verify worker unconditionally dispatches V2 through process_multisegment_job(), persists all 8 d5 segments + V2JobCommitment, and never touches V1."""
    import json
    from policy_service.app.models.policy_models import SecurityPolicy
    from sbom_service.app.models.sbom_models import Component, SBOMUpload
    from vulnerability_service.app.models.vulnerability_models import (
        SnapshotVulnerability,
        VulnerabilitySnapshot,
    )
    from zkp_service.app.models.zkp_models import ChunkProofSet, SegmentProof, V2JobCommitment

    qname = f"zkp:mp71_unit:{uuid.uuid4().hex}"
    queue, is_real_redis = _build_test_queue(qname)
    monkeypatch.setenv("V2_ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setenv("V2_CIRCUITS_DIR", str(Path(__file__).resolve().parents[3] / "V2_CIRCUITS"))

    engine = create_engine("sqlite:///:memory:")
    for table in Base.metadata.tables.values():
        table.schema = None
    for tbl in (
        SBOMUpload.__table__,
        Component.__table__,
        VulnerabilitySnapshot.__table__,
        SnapshotVulnerability.__table__,
        SecurityPolicy.__table__,
        ProofJob.__table__,
        V2JobCommitment.__table__,
        ChunkProofSet.__table__,
        SegmentProof.__table__,
    ):
        tbl.create(bind=engine, checkfirst=True)
    SessionLocal = sessionmaker(bind=engine)

    def _session_gen():
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    uid = uuid.uuid4()
    job_id = uuid.uuid4()
    sbom_id = uuid.uuid4()
    snap_id = uuid.uuid4()
    pol_id = uuid.uuid4()
    sbom_root = "0x" + "1" * 64
    vuln_root = "0x" + "2" * 64
    pol_hash = "0x" + "3" * 64
    with SessionLocal() as s:
        s.add(SBOMUpload(id=sbom_id, application_id=uuid.uuid4(), user_id=uid, format="CycloneDX", status="committed", sbom_root=sbom_root))
        s.add(Component(id=uuid.uuid4(), sbom_upload_id=sbom_id, name="lodash", version="4.17.21", purl="pkg:npm/lodash@4.17.21", purl_canonical="pkg:npm/lodash@4.17.21", component_hash="0x" + "a" * 64, position=0))
        s.add(Component(id=uuid.uuid4(), sbom_upload_id=sbom_id, name="requests", version="2.31.0", purl="pkg:pypi/requests@2.31.0", purl_canonical="pkg:pypi/requests@2.31.0", component_hash="0x" + "b" * 64, position=1))
        s.add(VulnerabilitySnapshot(id=snap_id, snapshot_label="mp71-snap", record_count=1, status="frozen", authoritative_smt_root=vuln_root))
        s.add(SnapshotVulnerability(id=uuid.uuid4(), snapshot_id=snap_id, advisory_id="CVE-2024-0001", source_name="osv", ecosystem="npm", package_name="lodash", cvss_base_score=5.0, severity="MEDIUM"))
        s.add(SecurityPolicy(id=pol_id, name="mp71-pol", max_allowed_cvss=7.0, max_allowed_cvss_int=70, policy_hash=pol_hash, is_active=1))
        s.add(
            ProofJob(
                id=job_id,
                user_id=uid,
                sbom_upload_id=sbom_id,
                snapshot_id=snap_id,
                policy_id=pol_id,
                status="pending",
                created_at=datetime.now(timezone.utc),
            )
        )
        s.commit()

    # Load real MP66 verified init proof bytes for sizing; pad mid/final to exact expected proof sizes
    mp66_proof = Path(r"E:\Project_Audit_Reports\MASTER PROMPTS\Master_Prompt_66\proofs\segment_init_v2_d5.proof")
    init_proof_bytes = mp66_proof.read_bytes()
    executed_segments: list[tuple[str, int]] = []
    v1_called = []

    class ForbiddenV1Prover:
        def __init__(self, _db):
            pass

        def process_job(self, *_a, **_kw):
            v1_called.append(True)
            raise AssertionError("V1 prover MUST NOT be called for a V2 job!")

    def fake_exec(s, _toml):
        executed_segments.append((s.segment_id, len(executed_segments)))
        pbytes = init_proof_bytes if s.segment_role == "init" else (b"\x01" * s.expected_proof_bytes)
        return V2ProofResult(
            segment_id=s.segment_id,
            protocol_version="2.0",
            depth_class=s.depth_class,
            proof_bytes=pbytes,
            proof_sha256=hashlib.sha256(pbytes).hexdigest(),
            proof_size_bytes=len(pbytes),
            witness_size_bytes=1024,
            acir_sha256=s.acir_sha256,
            vk_sha256=s.vk_sha256,
            manifest_digest=s.manifest_digest or "",
            verified=True,
            elapsed_seconds=0.01,
        )

    client = queue._get_client() if is_real_redis else None
    try:
        queue.enqueue(job_id, uid, protocol_version="2.0", depth_class=5)
        task = queue.dequeue(timeout_seconds=1)
        assert task is not None and task.protocol_version == "2.0" and task.depth_class == 5

        outcome = process_queued_task(
            queue,
            task,
            session_factory=_session_gen,
            prover_factory=ForbiddenV1Prover,
            v2_prover_factory=lambda db: V2ProverService(db, executor=fake_exec),
        )
        assert outcome == "completed"
        assert v1_called == []
        assert len(executed_segments) == 8
        with SessionLocal() as s:
            job = s.query(ProofJob).filter(ProofJob.id == job_id).one()
            assert job.status == "completed"
            assert job.protocol_version == "2.0"
            assert job.depth_class == 5
            assert job.total_chunks == 1
            assert job.total_segments == 8
            assert job.sbom_root == sbom_root
            assert job.vulnerability_db_root == vuln_root
            assert job.policy_hash == pol_hash
            manifest_path = Path(job.proof_artifact)
            assert manifest_path.is_file()
            manifest_bytes = manifest_path.read_bytes()
            assert job.proof_archive_hash == hashlib.sha256(manifest_bytes).hexdigest()
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            assert len(manifest["segments"]) == 8
            jc = s.query(V2JobCommitment).filter(V2JobCommitment.proof_job_id == job_id).one()
            assert jc.depth_class == 5
            assert jc.active_component_count == 2
            segs = s.query(SegmentProof).order_by(SegmentProof.segment_index.asc()).all()
            assert len(segs) == 8

        # Duplicate dispatch of completed job MUST be safely skipped (idempotent)
        queue.enqueue(job_id, uid, protocol_version="2.0", depth_class=5)
        dup_task = queue.dequeue(timeout_seconds=1)
        dup_outcome = process_queued_task(
            queue,
            dup_task,
            session_factory=_session_gen,
            prover_factory=ForbiddenV1Prover,
            v2_prover_factory=lambda db: V2ProverService(db, executor=fake_exec),
        )
        assert dup_outcome == "skipped_duplicate"
        assert len(executed_segments) == 8
    finally:
        if client is not None:
            client.delete(
                queue.queue_name,
                queue.processing_queue_name,
                queue.dead_letter_queue_name,
                queue.claims_hash_name,
            )
        engine.dispose()


def test_mp71_v2_worker_fails_closed_on_missing_snapshot_or_inactive_policy(tmp_path, monkeypatch):
    """Verify V2 worker fails closed (never falls back to V1) on unfrozen snapshot, inactive policy, or invalid depth."""
    from policy_service.app.models.policy_models import SecurityPolicy
    from sbom_service.app.models.sbom_models import Component, SBOMUpload
    from vulnerability_service.app.models.vulnerability_models import (
        SnapshotVulnerability,
        VulnerabilitySnapshot,
    )
    from zkp_service.app.models.zkp_models import ChunkProofSet, SegmentProof, V2JobCommitment

    monkeypatch.setenv("V2_ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setenv("V2_CIRCUITS_DIR", str(Path(__file__).resolve().parents[3] / "V2_CIRCUITS"))
    engine = create_engine("sqlite:///:memory:")
    for table in Base.metadata.tables.values():
        table.schema = None
    for tbl in (
        SBOMUpload.__table__,
        Component.__table__,
        VulnerabilitySnapshot.__table__,
        SnapshotVulnerability.__table__,
        SecurityPolicy.__table__,
        ProofJob.__table__,
        V2JobCommitment.__table__,
        ChunkProofSet.__table__,
        SegmentProof.__table__,
    ):
        tbl.create(bind=engine, checkfirst=True)
    SessionLocal = sessionmaker(bind=engine)

    def _session_gen():
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    queue, _ = _build_test_queue(f"zkp:mp71_fail:{uuid.uuid4().hex}")
    for case in ("unfrozen_snapshot", "inactive_policy", "invalid_depth"):
        uid, job_id, sbom_id, snap_id, pol_id = (uuid.uuid4() for _ in range(5))
        with SessionLocal() as s:
            s.add(SBOMUpload(id=sbom_id, application_id=uuid.uuid4(), user_id=uid, format="CycloneDX", status="committed", sbom_root="0x" + "1" * 64))
            s.add(Component(id=uuid.uuid4(), sbom_upload_id=sbom_id, name="lodash", version="4.17.21", purl="pkg:npm/lodash@4.17.21", purl_canonical="pkg:npm/lodash@4.17.21", component_hash="0x" + "a" * 64, position=0))
            s.add(VulnerabilitySnapshot(id=snap_id, snapshot_label=f"s-{case}", record_count=0, status="pending" if case == "unfrozen_snapshot" else "frozen", authoritative_smt_root="0x" + "2" * 64))
            s.add(SecurityPolicy(id=pol_id, name=f"p-{case}", max_allowed_cvss=7.0, max_allowed_cvss_int=70, policy_hash="0x" + "3" * 64, is_active=0 if case == "inactive_policy" else 1))
            s.add(ProofJob(id=job_id, user_id=uid, sbom_upload_id=sbom_id, snapshot_id=snap_id, policy_id=pol_id, status="pending", created_at=datetime.now(timezone.utc)))
            s.commit()

        from zkp_service.app.core.queue import QueuedProofTask

        bad_depth = 99 if case == "invalid_depth" else 5
        task = QueuedProofTask(job_id=job_id, user_id=uid, attempt=2, raw_payload=f"{case}", protocol_version="2.0", depth_class=bad_depth)

        class ForbiddenV1:
            def __init__(self, _db):
                pass
            def process_job(self, *_a, **_kw):
                raise AssertionError("V1 fallback forbidden!")

        outcome = process_queued_task(
            queue,
            task,
            session_factory=_session_gen,
            prover_factory=ForbiddenV1,
            v2_prover_factory=lambda db: V2ProverService(db, executor=lambda *_a: (_ for _ in ()).throw(AssertionError("executor should not run"))),
            max_retries=1,
        )
        assert outcome in ("failed_no_fallback", "failed"), f"unexpected outcome for {case}: {outcome}"
    engine.dispose()


def test_mp71_build_v2_init_prover_toml_valid():
    toml_str, pub = build_v2_init_prover_toml(5)
    assert 'depth_class = 5' in toml_str
    assert pub["depth_class"] == 5
    assert pub["active_component_count"] == 2
