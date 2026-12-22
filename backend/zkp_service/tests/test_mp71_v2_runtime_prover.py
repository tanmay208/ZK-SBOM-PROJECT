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


def test_mp71_v2_worker_executes_real_prover_contract_and_persists_hash():
    """Verify worker dispatches V2 to V2ProverService, persists proof hash, and never touches V1."""
    qname = f"zkp:mp71_unit:{uuid.uuid4().hex}"
    queue = RedisJobQueue(redis_url="redis://127.0.0.1:6379/0", queue_name=qname)
    engine = create_engine("sqlite:///:memory:")
    for table in Base.metadata.tables.values():
        table.schema = None
    ProofJob.__table__.create(bind=engine, checkfirst=True)
    SessionLocal = sessionmaker(bind=engine)

    def _session_gen():
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    uid = uuid.uuid4()
    job_id = uuid.uuid4()
    with SessionLocal() as s:
        s.add(
            ProofJob(
                id=job_id,
                user_id=uid,
                sbom_upload_id=uuid.uuid4(),
                snapshot_id=uuid.uuid4(),
                policy_id=uuid.uuid4(),
                status="pending",
                created_at=datetime.now(timezone.utc),
            )
        )
        s.commit()

    # Load a REAL MP66 verified proof artifact (segment_init_v2_d5) so format/size/hash are genuine
    mp66_proof = Path(r"E:\Project_Audit_Reports\Master_Prompt_66\proofs\segment_init_v2_d5.proof")
    proof_bytes = mp66_proof.read_bytes()
    spec = resolve_circuit_spec(
        protocol_version="2.0",
        segment_role="init",
        depth_class=5,
        public_input_schema_version="v2",
        verify_hashes=True,
    )

    v1_called = []

    class ForbiddenV1Prover:
        def __init__(self, _db):
            pass

        def process_job(self, *_a, **_kw):
            v1_called.append(True)
            raise AssertionError("V1 prover MUST NOT be called for a V2 job!")

    def fake_exec(s, _toml):
        return V2ProofResult(
            segment_id=s.segment_id,
            protocol_version="2.0",
            depth_class=s.depth_class,
            proof_bytes=proof_bytes,
            proof_sha256=hashlib.sha256(proof_bytes).hexdigest(),
            proof_size_bytes=len(proof_bytes),
            witness_size_bytes=25111944,
            acir_sha256=s.acir_sha256,
            vk_sha256=s.vk_sha256,
            manifest_digest=s.manifest_digest or "",
            verified=True,
            elapsed_seconds=0.1,
        )

    client = queue._get_client()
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
        with SessionLocal() as s:
            job = s.query(ProofJob).filter(ProofJob.id == job_id).one()
            assert job.status == "completed"
            assert job.proof_archive_hash == hashlib.sha256(proof_bytes).hexdigest()
    finally:
        client.delete(
            queue.queue_name,
            queue.processing_queue_name,
            queue.dead_letter_queue_name,
            queue.claims_hash_name,
        )
        engine.dispose()


def test_mp71_build_v2_init_prover_toml_valid():
    toml_str, pub = build_v2_init_prover_toml(5)
    assert 'depth_class = 5' in toml_str
    assert pub["depth_class"] == 5
    assert pub["active_component_count"] == 2
