"""
Focused regression tests for V2 worker retry metadata preservation
(MFAP-01 Final Closure — zkp_service/app/core/queue.py & worker.py).

Verifies all 13 required scenarios:
  1. V1 retry preserves V1 protocol identity.
  2. V2 d5 retry preserves V2 and d5.
  3. V2 d7 retry preserves V2 and d7.
  4. V2 d10 retry preserves V2 and d10.
  5. V2 d12 retry preserves V2 and d12.
  6. Metadata survives serialization/deserialization.
  7. Metadata survives multiple retry cycles.
  8. Missing V2 depth fails safely.
  9. Invalid depth fails safely.
 10. Unsupported protocol/depth combinations fail safely.
 11. A V2 retry cannot silently become a V1 job.
 12. Existing dead-letter and retry-limit behavior remains intact.
 13. Existing queue compatibility (legacy V1 message without protocol_version).
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from shared.crypto.version_dispatch import (
    V1_PROTOCOL_VERSION,
    V2_PROTOCOL_VERSION,
    V2_SUPPORTED_DEPTHS,
    VersionDispatchError,
)
from zkp_service.app.core.queue import QueuedProofTask, RedisJobQueue, _parse_task
from zkp_service.app.models.zkp_models import ChunkProofSet, ProofJob, SegmentProof
from zkp_service.app.worker import process_queued_task, reclaim_stale_processing


class InMemoryRedis:
    """Minimal in-memory Redis stub for queue retry metadata tests."""

    def __init__(self) -> None:
        self.lists: dict[str, list[str]] = {}
        self.hashes: dict[str, dict[str, str]] = {}

    def lpush(self, key: str, value: str) -> int:
        self.lists.setdefault(key, []).insert(0, value)
        return len(self.lists[key])

    def blmove(self, src: str, dst: str, timeout: int, src_dir: str = "RIGHT", dst_dir: str = "LEFT"):
        s_list = self.lists.setdefault(src, [])
        if not s_list:
            return None
        val = s_list.pop() if src_dir == "RIGHT" else s_list.pop(0)
        d_list = self.lists.setdefault(dst, [])
        if dst_dir == "LEFT":
            d_list.insert(0, val)
        else:
            d_list.append(val)
        return val

    def lrem(self, key: str, _count: int, value: str) -> int:
        arr = self.lists.get(key, [])
        if value in arr:
            arr.remove(value)
            return 1
        return 0

    def lrange(self, key: str, start: int, end: int) -> list[str]:
        arr = self.lists.get(key, [])
        return list(arr[start:] if end == -1 else arr[start : end + 1])

    def hset(self, key: str, field: str, value: str) -> int:
        self.hashes.setdefault(key, {})[field] = value
        return 1

    def hget(self, key: str, field: str) -> str | None:
        return self.hashes.get(key, {}).get(field)

    def hdel(self, key: str, field: str) -> int:
        return 1 if self.hashes.get(key, {}).pop(field, None) is not None else 0


@pytest.fixture
def sqlite_session_factory():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        execution_options={
            "schema_translate_map": {"zkp": None, "sbom": None, "vulnerability": None, "policy": None}
        },
    )
    ProofJob.__table__.create(bind=engine, checkfirst=True)
    ChunkProofSet.__table__.create(bind=engine, checkfirst=True)
    SegmentProof.__table__.create(bind=engine, checkfirst=True)
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    try:
        yield SessionLocal
    finally:
        engine.dispose()


def test_1_v1_retry_preserves_v1_protocol_identity():
    fake = InMemoryRedis()
    q = RedisJobQueue(client=fake)
    job_id, user_id = uuid.uuid4(), uuid.uuid4()
    q.enqueue(job_id, user_id, attempt=1, protocol_version=V1_PROTOCOL_VERSION)
    t1 = q.dequeue(timeout_seconds=1)
    assert t1 is not None and t1.protocol_version == "1.0" and t1.depth_class is None

    q.requeue_from_processing(t1, next_attempt=2)
    t2 = q.dequeue(timeout_seconds=1)
    assert t2 is not None
    assert t2.job_id == job_id
    assert t2.user_id == user_id
    assert t2.attempt == 2
    assert t2.protocol_version == "1.0"
    assert t2.depth_class is None
    assert fake.lrange(q.processing_queue_name, 0, -1) == [t2.raw_payload]


@pytest.mark.parametrize("depth", V2_SUPPORTED_DEPTHS)
def test_2_to_5_v2_retry_preserves_version_and_depth_class(depth: int):
    fake = InMemoryRedis()
    q = RedisJobQueue(client=fake)
    job_id, user_id = uuid.uuid4(), uuid.uuid4()
    q.enqueue(job_id, user_id, attempt=1, protocol_version=V2_PROTOCOL_VERSION, depth_class=depth)
    t1 = q.dequeue(timeout_seconds=1)
    assert t1 is not None and t1.protocol_version == "2.0" and t1.depth_class == depth

    new_raw = q.requeue_from_processing(t1, next_attempt=2)
    parsed_new = json.loads(new_raw)
    assert parsed_new["protocol_version"] == "2.0"
    assert parsed_new["depth_class"] == depth
    assert parsed_new["attempt"] == 2

    t2 = q.dequeue(timeout_seconds=1)
    assert t2 is not None
    assert t2.job_id == job_id
    assert t2.user_id == user_id
    assert t2.attempt == 2
    assert t2.protocol_version == "2.0"
    assert t2.depth_class == depth


def test_6_and_7_metadata_survives_serialization_and_multiple_retries():
    fake = InMemoryRedis()
    q = RedisJobQueue(client=fake)
    job_id, user_id = uuid.uuid4(), uuid.uuid4()
    q.enqueue(job_id, user_id, attempt=1, protocol_version="2.0", depth_class=12)

    current = q.dequeue(timeout_seconds=1)
    assert current is not None
    for next_attempt in (2, 3, 4):
        raw = q.requeue_from_processing(current, next_attempt=next_attempt)
        roundtripped = _parse_task(raw)
        assert roundtripped is not None
        assert roundtripped.protocol_version == "2.0"
        assert roundtripped.depth_class == 12
        assert roundtripped.attempt == next_attempt
        current = q.dequeue(timeout_seconds=1)
        assert current is not None
        assert current.job_id == job_id
        assert current.user_id == user_id
        assert current.protocol_version == "2.0"
        assert current.depth_class == 12
        assert current.attempt == next_attempt


def test_8_missing_v2_depth_fails_safely():
    fake = InMemoryRedis()
    q = RedisJobQueue(client=fake)
    job_id, user_id = uuid.uuid4(), uuid.uuid4()

    with pytest.raises(VersionDispatchError, match="depth_class"):
        q.enqueue(job_id, user_id, protocol_version="2.0", depth_class=None)

    raw_missing_depth = json.dumps({
        "job_id": str(job_id),
        "user_id": str(user_id),
        "attempt": 1,
        "protocol_version": "2.0",
    })
    assert _parse_task(raw_missing_depth) is None

    # Malformed V2 message in queue is routed straight to dead-letter
    fake.lpush(q.queue_name, raw_missing_depth)
    assert q.dequeue(timeout_seconds=1) is None
    assert len(fake.lrange(q.dead_letter_queue_name, 0, -1)) == 1

    tampered = QueuedProofTask(
        job_id=job_id, user_id=user_id, attempt=1, raw_payload="",
        protocol_version="2.0", depth_class=None,
    )
    with pytest.raises(VersionDispatchError):
        q.requeue_from_processing(tampered, next_attempt=2)


@pytest.mark.parametrize("bad_depth", [0, -1, 4, 6, 8, 9, 11, 13, 99, True, False, "10"])
def test_9_invalid_depth_fails_safely(bad_depth):
    fake = InMemoryRedis()
    q = RedisJobQueue(client=fake)
    with pytest.raises(VersionDispatchError):
        q.enqueue(uuid.uuid4(), uuid.uuid4(), protocol_version="2.0", depth_class=bad_depth)

    raw = json.dumps({
        "job_id": str(uuid.uuid4()),
        "user_id": str(uuid.uuid4()),
        "attempt": 1,
        "protocol_version": "2.0",
        "depth_class": bad_depth,
    })
    assert _parse_task(raw) is None


@pytest.mark.parametrize("protocol,depth", [("1.0", 5), ("1.0", 7), ("1.0", 12), ("3.0", 10), ("", 10)])
def test_10_unsupported_protocol_depth_combinations_fail_safely(protocol, depth):
    fake = InMemoryRedis()
    q = RedisJobQueue(client=fake)
    with pytest.raises(VersionDispatchError):
        q.enqueue(uuid.uuid4(), uuid.uuid4(), protocol_version=protocol, depth_class=depth)

    raw = json.dumps({
        "job_id": str(uuid.uuid4()),
        "user_id": str(uuid.uuid4()),
        "attempt": 1,
        "protocol_version": protocol,
        "depth_class": depth,
    })
    assert _parse_task(raw) is None


def test_11_v2_retry_cannot_silently_downgrade_to_v1():
    fake = InMemoryRedis()
    q = RedisJobQueue(client=fake)
    job_id, user_id = uuid.uuid4(), uuid.uuid4()
    raw_v2 = q.enqueue(job_id, user_id, attempt=1, protocol_version="2.0", depth_class=7)
    assert q.dequeue(timeout_seconds=1) is not None

    # Attempt to requeue the canonical V2 payload with mutated V1 metadata must fail closed
    downgraded_task = QueuedProofTask(
        job_id=job_id,
        user_id=user_id,
        attempt=1,
        raw_payload=raw_v2,
        protocol_version="1.0",
        depth_class=None,
    )
    with pytest.raises(VersionDispatchError, match="canonical processing payload"):
        q.requeue_from_processing(downgraded_task, next_attempt=2)


def test_12_and_13_worker_retry_limit_dead_letter_and_legacy_v1_compat(sqlite_session_factory):
    fake = InMemoryRedis()
    q = RedisJobQueue(client=fake)
    job_id, user_id = uuid.uuid4(), uuid.uuid4()

    with sqlite_session_factory() as db:
        db.add(
            ProofJob(
                id=job_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
                policy_id=uuid.uuid4(), status="running", user_id=user_id,
                created_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

    # Legacy V1 task without protocol_version field parses as V1
    legacy_raw = json.dumps({"job_id": str(uuid.uuid4()), "user_id": str(user_id), "attempt": 1})
    legacy_task = _parse_task(legacy_raw)
    assert legacy_task is not None and legacy_task.protocol_version == "1.0" and legacy_task.depth_class is None

    # V2 d7 stranded processing task reclaims and preserves V2 d7 on retry, then exhausts at max_retries=1
    q.enqueue(job_id, user_id, attempt=1, protocol_version="2.0", depth_class=7)
    t1 = q.dequeue(timeout_seconds=1)
    assert t1 is not None

    with sqlite_session_factory() as db:
        assert reclaim_stale_processing(q, db, processing_stale_seconds=0, max_retries=1) == 1

    t2 = q.dequeue(timeout_seconds=1)
    assert t2 is not None and t2.attempt == 2 and t2.protocol_version == "2.0" and t2.depth_class == 7

    with sqlite_session_factory() as db:
        db.query(ProofJob).filter(ProofJob.id == job_id).one().status = "running"
        db.commit()
        assert reclaim_stale_processing(q, db, processing_stale_seconds=0, max_retries=1) == 1
        assert db.query(ProofJob).filter(ProofJob.id == job_id).one().status == "failed"

    # Malformed payload moves to dead-letter during reclaim
    fake.lpush(q.processing_queue_name, "{corrupt")
    with sqlite_session_factory() as db:
        assert reclaim_stale_processing(q, db, processing_stale_seconds=0, max_retries=1) == 1
    assert "{corrupt" in fake.lrange(q.dead_letter_queue_name, 0, -1)

    # Worker process_queued_task retry preserves V2 d5 and never invokes V1 prover
    v2_retry_job = uuid.uuid4()
    with sqlite_session_factory() as db:
        db.add(
            ProofJob(
                id=v2_retry_job, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
                policy_id=uuid.uuid4(), status="pending", user_id=user_id,
                created_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

    def _sf():
        s = sqlite_session_factory()
        try:
            yield s
        finally:
            s.close()

    class TransientV2Prover:
        def __init__(self, _db):
            pass

        def process_job(self, jid, *, spec, user_id=None):
            assert spec.protocol_version == "2.0" and spec.depth_class == 5
            raise RuntimeError("transient v2 error")

    class ForbiddenV1:
        def __init__(self, _db):
            pass

        def process_job(self, *_a, **_kw):
            raise AssertionError("V1 prover must never be invoked for V2 job")

    q.enqueue(v2_retry_job, user_id, attempt=1, protocol_version="2.0", depth_class=5)
    t_v2 = q.dequeue(timeout_seconds=1)
    assert t_v2 is not None
    res = process_queued_task(
        q,
        t_v2,
        session_factory=_sf,
        prover_factory=ForbiddenV1,
        v2_prover_factory=TransientV2Prover,
        max_retries=1,
    )
    assert res == "retried"
    t_v2_next = q.dequeue(timeout_seconds=1)
    assert t_v2_next is not None
    assert t_v2_next.protocol_version == "2.0"
    assert t_v2_next.depth_class == 5
    assert t_v2_next.attempt == 2
