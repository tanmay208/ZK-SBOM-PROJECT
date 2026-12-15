"""
Live Redis integration tests for Phase 2A RedisJobQueue (Master Prompt 20).

Connects to local Redis (default REDIS_URL or redis://127.0.0.1:6379/0) using
isolated test queue keys (`zkp:pytest_live_<uuid>`) and cleans up all created
keys in a fixture finalizer so shared queues (`zkp:proof_jobs`) are untouched.
Skipped automatically when no live Redis server is reachable on that port.
"""
from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

import pytest

_BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from zkp_service.app.core.queue import QueueUnavailableError, RedisJobQueue  # noqa: E402


def _live_redis_url() -> str:
    return os.environ.get("LIVE_REDIS_TEST_URL", "redis://127.0.0.1:6379/0").strip()


@pytest.fixture()
def live_queue():
    q_name = f"zkp:pytest_live_{uuid.uuid4().hex[:10]}"
    q = RedisJobQueue(redis_url=_live_redis_url(), queue_name=q_name)
    try:
        if not q.ping():
            pytest.skip("Live Redis ping returned False")
    except QueueUnavailableError as exc:
        pytest.skip(f"Live Redis not reachable for integration test: {exc}")

    yield q

    try:
        q._get_client().delete(
            q.queue_name,
            q.processing_queue_name,
            q.dead_letter_queue_name,
            q.claims_hash_name,
        )
    except Exception:
        pass


def test_live_redis_enqueue_blmove_claim_and_ack(live_queue: RedisJobQueue) -> None:
    job_id = uuid.uuid4()
    user_id = uuid.uuid4()

    raw = live_queue.enqueue(job_id, user_id, attempt=1)
    assert raw
    assert str(job_id) in live_queue.list_pending_job_ids()

    task = live_queue.dequeue(timeout_seconds=2)
    assert task is not None
    assert task.job_id == job_id
    assert task.user_id == user_id
    assert task.attempt == 1

    entries = live_queue.list_processing_entries()
    assert len(entries) == 1
    assert entries[0][1] is not None and entries[0][1].job_id == job_id
    assert entries[0][2] is not None and entries[0][2] >= 0.0

    live_queue.ack(task.raw_payload)
    assert live_queue.list_processing_entries() == []
    assert str(job_id) not in live_queue.list_pending_job_ids()


def test_live_redis_requeue_increments_attempt_and_clears_old_processing(live_queue: RedisJobQueue) -> None:
    job_id = uuid.uuid4()
    user_id = uuid.uuid4()

    live_queue.enqueue(job_id, user_id, attempt=1)
    first = live_queue.dequeue(timeout_seconds=2)
    assert first is not None and first.attempt == 1

    live_queue.requeue_from_processing(first, next_attempt=2)
    assert live_queue.list_processing_entries() == []
    assert str(job_id) in live_queue.list_pending_job_ids()

    second = live_queue.dequeue(timeout_seconds=2)
    assert second is not None
    assert second.job_id == job_id
    assert second.attempt == 2
    live_queue.ack(second.raw_payload)
    assert live_queue.list_processing_entries() == []


def test_live_redis_poison_pill_moves_to_dead_letter(live_queue: RedisJobQueue) -> None:
    live_queue._get_client().lpush(live_queue.queue_name, "{not-valid-json")

    task = live_queue.dequeue(timeout_seconds=2)
    assert task is None
    assert live_queue.list_processing_entries() == []

    dlq = live_queue._get_client().lrange(live_queue.dead_letter_queue_name, 0, -1)
    assert dlq == ["{not-valid-json"]


def test_live_redis_unreachable_raises_queue_unavailable() -> None:
    q = RedisJobQueue(redis_url="redis://127.0.0.1:65499/0", queue_name="zkp:pytest_unreachable")
    with pytest.raises(QueueUnavailableError):
        q.ping()
