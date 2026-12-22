"""MP70 / Phase 5C-5: HTTP schema, live Redis queue, and worker versioned-dispatch tests."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from shared.crypto.version_dispatch import VersionDispatchError
from shared.database import Base
from zkp_service.app.core.queue import RedisJobQueue, _parse_task
from zkp_service.app.models.zkp_models import ProofJob
from zkp_service.app.schemas.zkp_schemas import GenerateProofRequest
from zkp_service.app.worker import process_queued_task


def test_http_request_schema_version_validation():
    ids = {
        "sbom_upload_id": str(uuid.uuid4()),
        "snapshot_id": str(uuid.uuid4()),
        "policy_id": str(uuid.uuid4()),
    }
    # Legacy V1 request omits protocol_version -> defaults to "1.0"
    r_default = GenerateProofRequest(**ids)
    assert r_default.protocol_version == "1.0"
    assert r_default.depth_class is None

    # Explicit V2 with supported depth class
    for d in (5, 7, 10, 12):
        r_v2 = GenerateProofRequest(**ids, protocol_version="2.0", depth_class=d)
        assert r_v2.protocol_version == "2.0"
        assert r_v2.depth_class == d

    # Invalid / malformed / unsupported versions rejected
    for bad in (None, "", " ", "1", "2", "3.0", "v2"):
        with pytest.raises((ValidationError, VersionDispatchError)):
            GenerateProofRequest(**ids, protocol_version=bad)

    # Unsupported depth_class rejected
    with pytest.raises(ValidationError):
        GenerateProofRequest(**ids, protocol_version="2.0", depth_class=8)


def test_queue_parse_rejects_invalid_version_and_depth():
    base = {
        "job_id": str(uuid.uuid4()),
        "user_id": str(uuid.uuid4()),
        "attempt": 1,
        "enqueued_at": datetime.now(timezone.utc).isoformat(),
    }
    # Legacy task without protocol_version -> "1.0"
    t_legacy = _parse_task(json.dumps(base))
    assert t_legacy is not None and t_legacy.protocol_version == "1.0"

    # Valid V2 task preserves version and depth_class
    t_v2 = _parse_task(json.dumps({**base, "protocol_version": "2.0", "depth_class": 10}))
    assert t_v2 is not None and t_v2.protocol_version == "2.0" and t_v2.depth_class == 10

    # Unsupported version -> None (routed to dead_letter, never silently defaults to V1)
    assert _parse_task(json.dumps({**base, "protocol_version": "3.0"})) is None
    assert _parse_task(json.dumps({**base, "protocol_version": ""})) is None
    assert _parse_task(json.dumps({**base, "protocol_version": "2.0", "depth_class": 8})) is None
    assert _parse_task(json.dumps({**base, "protocol_version": "1.0", "depth_class": 5})) is None


def test_live_redis_version_roundtrip_and_worker_no_fallback():
    qname = f"zkp:mp70_test:{uuid.uuid4().hex}"
    queue = RedisJobQueue(redis_url="redis://127.0.0.1:6379/0", queue_name=qname)
    assert queue.ping() is True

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
    v1_job_id = uuid.uuid4()
    v2_job_id = uuid.uuid4()

    with SessionLocal() as s:
        for jid in (v1_job_id, v2_job_id):
            s.add(
                ProofJob(
                    id=jid,
                    user_id=uid,
                    sbom_upload_id=uuid.uuid4(),
                    snapshot_id=uuid.uuid4(),
                    policy_id=uuid.uuid4(),
                    status="pending",
                    created_at=datetime.now(timezone.utc),
                )
            )
        s.commit()

    client = queue._get_client()
    try:
        # Enqueue V1 and V2 jobs to live Redis (isolated namespace)
        queue.enqueue(v1_job_id, uid, protocol_version="1.0")
        queue.enqueue(v2_job_id, uid, protocol_version="2.0", depth_class=10)

        t1 = queue.dequeue(timeout_seconds=1)
        assert t1 is not None and t1.job_id == v1_job_id and t1.protocol_version == "1.0"

        v1_called = []

        class FakeV1Prover:
            def __init__(self, db):
                self.db = db

            def process_job(self, job_id, user_id=None, defer_terminal_failure_on_transient=False):
                v1_called.append(job_id)
                j = self.db.query(ProofJob).filter(ProofJob.id == job_id).one()
                j.status = "completed"
                self.db.commit()
                return j

        res_v1 = process_queued_task(queue, t1, session_factory=_session_gen, prover_factory=FakeV1Prover)
        assert res_v1 == "completed"
        assert v1_called == [v1_job_id]

        # V2 task: MUST fail closed without calling V1 prover!
        t2 = queue.dequeue(timeout_seconds=1)
        assert t2 is not None and t2.job_id == v2_job_id and t2.protocol_version == "2.0" and t2.depth_class == 10

        v1_called.clear()
        res_v2 = process_queued_task(queue, t2, session_factory=_session_gen, prover_factory=FakeV1Prover)
        assert res_v2 == "failed_no_fallback"
        assert v1_called == []
        with SessionLocal() as s:
            j2 = s.query(ProofJob).filter(ProofJob.id == v2_job_id).one()
            assert j2.status == "failed"
    finally:
        # Clean up ONLY our isolated test keys (NEVER flush Redis!)
        client.delete(
            queue.queue_name,
            queue.processing_queue_name,
            queue.dead_letter_queue_name,
            queue.claims_hash_name,
        )
        engine.dispose()
