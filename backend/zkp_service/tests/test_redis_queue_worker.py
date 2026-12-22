import json
import threading
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from shared.auth import get_current_user
from shared.database import Base, get_session
from shared.models.user import User
from zkp_service.app.core.job_lock import get_job_lock_manager
from zkp_service.app.core.queue import QueueUnavailableError, QueuedProofTask, RedisJobQueue
from zkp_service.app.main import app
from zkp_service.app.models.zkp_models import ChunkProofSet, ProofJob, SegmentProof
from zkp_service.app.worker import process_queued_task, recover_abandoned_jobs, run_worker_loop


class FakeRedisClient:
    """In-memory Redis list implementation for reliable queue unit tests."""

    def __init__(self, *, fail_on: set[str] | None = None):
        self.lists: dict[str, list[str]] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.fail_on = fail_on or set()
        self.lock = threading.Lock()

    def ping(self) -> bool:
        if "ping" in self.fail_on:
            raise QueueUnavailableError("Redis down")
        return True

    def lpush(self, key: str, value: str) -> int:
        if "lpush" in self.fail_on:
            raise QueueUnavailableError("Redis lpush failed")
        with self.lock:
            self.lists.setdefault(key, []).insert(0, value)
            return len(self.lists[key])

    def blmove(self, src: str, dst: str, timeout: int, src_dir: str = "RIGHT", dst_dir: str = "LEFT"):
        if "blmove" in self.fail_on:
            raise QueueUnavailableError("Redis blmove failed")
        with self.lock:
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

    def lrem(self, key: str, count: int, value: str) -> int:
        if "lrem" in self.fail_on:
            raise QueueUnavailableError("Redis lrem failed")
        with self.lock:
            arr = self.lists.get(key, [])
            if value in arr:
                arr.remove(value)
                return 1
            return 0

    def lrange(self, key: str, start: int, end: int) -> list[str]:
        if "lrange" in self.fail_on:
            raise QueueUnavailableError("Redis lrange failed")
        with self.lock:
            arr = self.lists.get(key, [])
            return list(arr[start:] if end == -1 else arr[start : end + 1])

    def hset(self, key: str, field: str, value: str) -> int:
        with self.lock:
            self.hashes.setdefault(key, {})[field] = value
            return 1

    def hget(self, key: str, field: str) -> str | None:
        with self.lock:
            return self.hashes.get(key, {}).get(field)

    def hdel(self, key: str, field: str) -> int:
        with self.lock:
            return 1 if self.hashes.get(key, {}).pop(field, None) is not None else 0


@pytest.fixture
def sqlite_db():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        execution_options={"schema_translate_map": {"zkp": None, "sbom": None, "vulnerability": None, "policy": None}},
    )
    ProofJob.__table__.create(bind=engine, checkfirst=True)
    ChunkProofSet.__table__.create(bind=engine, checkfirst=True)
    SegmentProof.__table__.create(bind=engine, checkfirst=True)
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    return SessionLocal, engine


def _make_session_factory(SessionLocal):
    def _factory():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()
    return _factory


def test_1_api_submission_and_minimal_queue_dispatch():
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    user_id = uuid.UUID("11111111-1111-1111-1111-111111111111")
    job_id = uuid.uuid4()

    mock_db = MagicMock()
    mock_db.query.return_value.filter.return_value.all.return_value = []
    app.dependency_overrides[get_session] = lambda: mock_db
    app.dependency_overrides[get_current_user] = lambda: User(id=user_id, username="vendor", role="vendor")
    client = TestClient(app, raise_server_exceptions=False)
    try:
        with patch("zkp_service.app.api.routes.zkp_routes.ZKPRepository") as mock_repo_cls, \
             patch("zkp_service.app.api.routes.zkp_routes.get_job_queue", return_value=queue):
            mock_repo_cls.return_value.create_job.return_value = ProofJob(
                id=job_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
                policy_id=uuid.uuid4(), status="pending", user_id=user_id,
                created_at=datetime.now(timezone.utc),
            )
            resp = client.post("/api/v1/zkp/generate", json={
                "sbom_upload_id": str(uuid.uuid4()),
                "snapshot_id": str(uuid.uuid4()),
                "policy_id": str(uuid.uuid4()),
            })
        assert resp.status_code == 202
        raw_items = fake_redis.lrange(queue.queue_name, 0, -1)
        assert len(raw_items) == 1
        payload = json.loads(raw_items[0])
        assert set(payload.keys()) == {"job_id", "user_id", "attempt", "enqueued_at", "protocol_version"}
        assert payload["protocol_version"] == "1.0"
        assert payload["job_id"] == str(job_id)
        assert payload["user_id"] == str(user_id)
        assert payload["attempt"] == 1
    finally:
        app.dependency_overrides.pop(get_session, None)
        app.dependency_overrides.pop(get_current_user, None)


def test_2_and_9_db_creation_followed_by_redis_unavailable_fails_explicitly(sqlite_db):
    SessionLocal, _ = sqlite_db
    user_id = uuid.uuid4()
    down_queue = RedisJobQueue(client=FakeRedisClient(fail_on={"lpush"}))

    db = SessionLocal()
    app.dependency_overrides[get_session] = lambda: db
    app.dependency_overrides[get_current_user] = lambda: User(id=user_id, username="vendor", role="vendor")
    client = TestClient(app, raise_server_exceptions=False)
    try:
        with patch("zkp_service.app.api.routes.zkp_routes.ZKPRepository.create_job") as mock_create, \
             patch("zkp_service.app.api.routes.zkp_routes.get_job_queue", return_value=down_queue):
            job_id = uuid.uuid4()
            job = ProofJob(
                id=job_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
                policy_id=uuid.uuid4(), status="pending", user_id=user_id,
                created_at=datetime.now(timezone.utc),
            )
            def _create_side_effect(*_a, **_kw):
                db.add(job)
                db.commit()
                return job
            mock_create.side_effect = _create_side_effect

            resp = client.post("/api/v1/zkp/generate", json={
                "sbom_upload_id": str(uuid.uuid4()),
                "snapshot_id": str(uuid.uuid4()),
                "policy_id": str(uuid.uuid4()),
            })
        assert resp.status_code == 503
        db.refresh(job)
        assert job.status == "failed"
        assert "Redis unavailable" in (job.error_message or "")
    finally:
        db.close()
        app.dependency_overrides.pop(get_session, None)
        app.dependency_overrides.pop(get_current_user, None)


def test_3_and_5_valid_execution_and_duplicate_delivery_idempotency(sqlite_db):
    SessionLocal, _ = sqlite_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    user_id = uuid.uuid4()
    job_id = uuid.uuid4()

    db = SessionLocal()
    db.add(ProofJob(
        id=job_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
        policy_id=uuid.uuid4(), status="pending", user_id=user_id,
        created_at=datetime.now(timezone.utc),
    ))
    db.commit()
    db.close()

    # Enqueue duplicate messages
    queue.enqueue(job_id, user_id, attempt=1)
    queue.enqueue(job_id, user_id, attempt=1)

    calls = []
    class FakeProver:
        def __init__(self, session):
            self.s = session
        def process_job(self, jid, user_id=None):
            calls.append((jid, user_id))
            j = self.s.query(ProofJob).filter(ProofJob.id == jid).first()
            j.status = "completed"
            j.completed_at = datetime.now(timezone.utc)
            self.s.commit()
            return j

    sf = _make_session_factory(SessionLocal)
    task1 = queue.dequeue(timeout_seconds=1)
    res1 = process_queued_task(queue, task1, session_factory=sf, prover_factory=FakeProver)
    assert res1 == "completed"

    task2 = queue.dequeue(timeout_seconds=1)
    res2 = process_queued_task(queue, task2, session_factory=sf, prover_factory=FakeProver)
    assert res2 == "skipped_duplicate"
    assert len(calls) == 1
    assert fake_redis.lrange(queue.processing_queue_name, 0, -1) == []


def test_4_two_workers_claiming_same_job_is_mutually_exclusive(sqlite_db):
    SessionLocal, engine = sqlite_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    user_id = uuid.uuid4()
    job_id = uuid.uuid4()

    db = SessionLocal()
    db.add(ProofJob(
        id=job_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
        policy_id=uuid.uuid4(), status="pending", user_id=user_id,
        created_at=datetime.now(timezone.utc),
    ))
    db.commit()
    db.close()

    queue.enqueue(job_id, user_id, attempt=1)
    task = queue.dequeue(timeout_seconds=1)

    # Simulate Worker 1 holding advisory lock
    lock_w1 = get_job_lock_manager(engine).acquire_worker_lock(job_id)
    try:
        res_w2 = process_queued_task(
            queue, task, session_factory=_make_session_factory(SessionLocal), prover_factory=MagicMock()
        )
        assert res_w2 == "skipped_locked"
    finally:
        lock_w1.release()


def test_6_and_7_worker_restart_recovery_preserves_queued_pending_and_recovers_abandoned(sqlite_db):
    SessionLocal, _ = sqlite_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    user_id = uuid.uuid4()

    queued_pending_id = uuid.uuid4()
    abandoned_running_id = uuid.uuid4()
    stale_orphan_pending_id = uuid.uuid4()

    db = SessionLocal()
    db.add(ProofJob(
        id=queued_pending_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
        policy_id=uuid.uuid4(), status="pending", user_id=user_id,
        created_at=datetime.now(timezone.utc),
    ))
    db.add(ProofJob(
        id=abandoned_running_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
        policy_id=uuid.uuid4(), status="running", user_id=user_id,
        created_at=datetime.now(timezone.utc),
    ))
    db.add(ProofJob(
        id=stale_orphan_pending_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
        policy_id=uuid.uuid4(), status="pending", user_id=user_id,
        created_at=datetime.now(timezone.utc) - timedelta(seconds=300),
    ))
    db.commit()

    # Only queued_pending_id is in Redis
    queue.enqueue(queued_pending_id, user_id, attempt=1)

    recovered = recover_abandoned_jobs(queue, db, pending_grace_seconds=120)
    assert recovered == 2

    assert db.query(ProofJob).filter(ProofJob.id == queued_pending_id).first().status == "pending"
    assert db.query(ProofJob).filter(ProofJob.id == abandoned_running_id).first().status == "failed"
    assert db.query(ProofJob).filter(ProofJob.id == stale_orphan_pending_id).first().status == "failed"
    db.close()


def test_8_retry_exhaustion_and_terminal_failure(sqlite_db):
    SessionLocal, _ = sqlite_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    user_id = uuid.uuid4()
    job_id = uuid.uuid4()

    db = SessionLocal()
    db.add(ProofJob(
        id=job_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
        policy_id=uuid.uuid4(), status="pending", user_id=user_id,
        created_at=datetime.now(timezone.utc),
    ))
    db.commit()
    db.close()

    class TransientErrorProver:
        def __init__(self, session):
            pass
        def process_job(self, jid, user_id=None):
            raise RuntimeError("Transient worker failure")

    sf = _make_session_factory(SessionLocal)
    queue.enqueue(job_id, user_id, attempt=1)

    # Attempt 1 -> retried as attempt 2 (max_retries=1)
    t1 = queue.dequeue(timeout_seconds=1)
    assert process_queued_task(queue, t1, session_factory=sf, prover_factory=TransientErrorProver, max_retries=1) == "retried"

    # Attempt 2 -> retry exhausted -> terminal failed
    t2 = queue.dequeue(timeout_seconds=1)
    assert t2.attempt == 2
    assert process_queued_task(queue, t2, session_factory=sf, prover_factory=TransientErrorProver, max_retries=1) == "failed"

    db = SessionLocal()
    job = db.query(ProofJob).filter(ProofJob.id == job_id).first()
    assert job.status == "failed"
    assert "failed after 2 attempt" in (job.error_message or "")
    db.close()


def test_10_worker_handles_redis_unavailable_gracefully(sqlite_db):
    SessionLocal, _ = sqlite_db
    down_queue = RedisJobQueue(client=FakeRedisClient(fail_on={"blmove", "lrange"}))
    stop = threading.Event()
    # Run 1 bounded loop iteration; stop inside wait
    with patch("zkp_service.app.worker.get_session", side_effect=_make_session_factory(SessionLocal)), \
         patch.object(stop, "wait", side_effect=lambda *_args, **_kw: stop.set()):
        run_worker_loop(queue=down_queue, stop_event=stop, max_iterations=2)
    assert stop.is_set()


def test_11_and_12_graceful_shutdown_and_prover_invocation(sqlite_db):
    SessionLocal, _ = sqlite_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    user_id = uuid.uuid4()
    job_id = uuid.uuid4()

    db = SessionLocal()
    db.add(ProofJob(
        id=job_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
        policy_id=uuid.uuid4(), status="pending", user_id=user_id,
        created_at=datetime.now(timezone.utc),
    ))
    db.commit()
    db.close()

    stop = threading.Event()
    invoked = {}

    class ShutdownProver:
        def __init__(self, session):
            self.s = session
        def process_job(self, jid, user_id=None):
            invoked["args"] = (jid, user_id)
            j = self.s.query(ProofJob).filter(ProofJob.id == jid).first()
            j.status = "running"
            self.s.commit()
            stop.set()  # simulate SIGTERM arriving during execution
            return j

    queue.enqueue(job_id, user_id, attempt=1)
    task = queue.dequeue(timeout_seconds=1)
    res = process_queued_task(
        queue, task, session_factory=_make_session_factory(SessionLocal),
        prover_factory=ShutdownProver, stop_event=stop,
    )
    assert res == "interrupted"
    assert invoked["args"] == (job_id, user_id)

    db = SessionLocal()
    job = db.query(ProofJob).filter(ProofJob.id == job_id).first()
    assert job.status == "failed"
    assert "shutdown" in (job.error_message or "").lower()
    db.close()


def test_13_outbox_reconciliation_dispatches_undispatched_pending_job(sqlite_db):
    """Priority 1: API crash after DB commit and before Redis enqueue is recovered via outbox."""
    SessionLocal, _ = sqlite_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    user_id = uuid.uuid4()
    job_id = uuid.uuid4()

    db = SessionLocal()
    db.add(ProofJob(
        id=job_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
        policy_id=uuid.uuid4(), status="pending", user_id=user_id,
        created_at=datetime.now(timezone.utc) - timedelta(seconds=20),
    ))
    db.commit()

    # Redis queue is initially empty (simulating API crash before enqueue)
    assert queue.list_pending_job_ids() == set()
    actions = recover_abandoned_jobs(queue, db, outbox_fail_timeout_seconds=300)
    assert actions == 1
    assert str(job_id) in queue.list_pending_job_ids()
    assert db.query(ProofJob).filter(ProofJob.id == job_id).first().status == "pending"
    db.close()


def test_14_stale_processing_reclaim_and_two_worker_race_and_malformed_dlq(sqlite_db):
    """Priority 2: Worker crash after BLMOVE, two-worker reclaim race, and malformed poison pill."""
    from zkp_service.app.worker import reclaim_stale_processing

    SessionLocal, engine = sqlite_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    user_id = uuid.uuid4()
    job_id = uuid.uuid4()

    db = SessionLocal()
    db.add(ProofJob(
        id=job_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
        policy_id=uuid.uuid4(), status="running", user_id=user_id,
        created_at=datetime.now(timezone.utc) - timedelta(seconds=60),
    ))
    db.commit()

    # Put malformed poison pill + valid job in queue and dequeue both into :processing
    fake_redis.lpush(queue.queue_name, "{not-valid-json")
    assert queue.dequeue(timeout_seconds=1) is None  # malformed routed to dead_letter
    assert len(fake_redis.lrange(queue.dead_letter_queue_name, 0, -1)) == 1
    assert fake_redis.lrange(queue.processing_queue_name, 0, -1) == []

    queue.enqueue(job_id, user_id, attempt=1)
    task = queue.dequeue(timeout_seconds=1)
    assert task is not None
    assert len(fake_redis.lrange(queue.processing_queue_name, 0, -1)) == 1

    # Simulate another worker holding advisory lock -> reclaim must skip
    lock = get_job_lock_manager(engine).acquire_worker_lock(job_id)
    try:
        assert reclaim_stale_processing(queue, db, processing_stale_seconds=0, max_retries=2) == 0
    finally:
        lock.release()

    # Now lock is free (crashed worker) -> reclaim resets running -> pending and re-enqueues attempt 2
    assert reclaim_stale_processing(queue, db, processing_stale_seconds=0, max_retries=2) == 1
    db.refresh(db.query(ProofJob).filter(ProofJob.id == job_id).first())
    assert db.query(ProofJob).filter(ProofJob.id == job_id).first().status == "pending"
    assert fake_redis.lrange(queue.processing_queue_name, 0, -1) == []
    requeued = queue.dequeue(timeout_seconds=1)
    assert requeued is not None and requeued.attempt == 2
    db.close()


def test_15_transient_running_failure_resets_to_pending_and_succeeds_on_retry(sqlite_db):
    """Priority 3: A job that transitions to 'running' and fails transiently resets to 'pending' and completes on retry."""
    SessionLocal, _ = sqlite_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    user_id = uuid.uuid4()
    job_id = uuid.uuid4()

    db = SessionLocal()
    db.add(ProofJob(
        id=job_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
        policy_id=uuid.uuid4(), status="pending", user_id=user_id,
        created_at=datetime.now(timezone.utc),
    ))
    db.commit()
    db.close()

    attempts = []

    class FlakyProver:
        def __init__(self, session):
            self.s = session
        def process_job(self, jid, user_id=None):
            attempts.append(jid)
            j = self.s.query(ProofJob).filter(ProofJob.id == jid).first()
            if len(attempts) == 1:
                j.status = "running"
                self.s.commit()
                raise RuntimeError("Transient subprocess error")
            j.status = "completed"
            j.completed_at = datetime.now(timezone.utc)
            self.s.commit()
            return j

    sf = _make_session_factory(SessionLocal)
    queue.enqueue(job_id, user_id, attempt=1)

    t1 = queue.dequeue(timeout_seconds=1)
    assert process_queued_task(queue, t1, session_factory=sf, prover_factory=FlakyProver, max_retries=2) == "retried"

    t2 = queue.dequeue(timeout_seconds=1)
    assert t2.attempt == 2
    assert process_queued_task(queue, t2, session_factory=sf, prover_factory=FlakyProver, max_retries=2) == "completed"

    db = SessionLocal()
    assert db.query(ProofJob).filter(ProofJob.id == job_id).first().status == "completed"
    db.close()


def test_16_worker_standalone_mapper_and_rollback_safety(sqlite_db):
    """Phase 2A fix regression: standalone worker registers 'users' FK and rolls back failed DB transactions safely."""
    import os
    import subprocess
    import sys

    env = os.environ.copy()
    env["PYTHONPATH"] = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    subprocess.check_call(
        [
            sys.executable,
            "-c",
            "from sqlalchemy.orm import configure_mappers; import zkp_service.app.worker; configure_mappers()",
        ],
        env=env,
    )

    SessionLocal, _ = sqlite_db
    fake_redis = FakeRedisClient()
    queue = RedisJobQueue(client=fake_redis)
    user_id = uuid.uuid4()
    job_id = uuid.uuid4()

    db = SessionLocal()
    db.add(ProofJob(
        id=job_id, sbom_upload_id=uuid.uuid4(), snapshot_id=uuid.uuid4(),
        policy_id=uuid.uuid4(), status="pending", user_id=user_id,
        created_at=datetime.now(timezone.utc),
    ))
    db.commit()
    db.close()

    class BrokenTxProver:
        def __init__(self, session):
            self.s = session
        def process_job(self, jid, user_id=None):
            from sqlalchemy.exc import IntegrityError
            raise IntegrityError("SELECT 1", {}, Exception("simulated sql failure"))

    queue.enqueue(job_id, user_id, attempt=1)
    task = queue.dequeue(timeout_seconds=1)
    res = process_queued_task(
        queue, task, session_factory=_make_session_factory(SessionLocal),
        prover_factory=BrokenTxProver, max_retries=0,
    )
    assert res == "failed"
    db = SessionLocal()
    assert db.query(ProofJob).filter(ProofJob.id == job_id).first().status == "failed"
    db.close()
