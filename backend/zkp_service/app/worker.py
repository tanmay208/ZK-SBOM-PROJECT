"""
Dedicated ZKP Proving Worker Entry Point (Phase 2A).

Consumes minimal job identifiers from the durable Redis queue, acquires the
authoritative PostgreSQL advisory lock via JobLockManager, loads the ProofJob
from PostgreSQL, and executes ProverService.process_job().

Also provides:
- Outbox reconciliation (re-dispatches undispatched pending DB jobs).
- Stale Redis processing-list reclamation (recovers jobs after worker crash).
- Dead-letter routing for malformed payloads.
"""
from __future__ import annotations

import logging
import os
import signal
import threading
import time
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy import text

from shared.crypto.version_dispatch import (
    V1_PROTOCOL_VERSION,
    V2_PROTOCOL_VERSION,
    VersionDispatchError,
    dispatch_prove,
    resolve_circuit_spec,
    validate_protocol_version,
)
from shared.database import (
    clear_session_tenant_user_id,
    get_engine,
    get_session,
    set_session_tenant_user_id,
)
from shared.logging import audit_log, reset_correlation_id, set_correlation_id
# Register all ORM models on Base.metadata for standalone worker mappers
import shared.models.user  # noqa: F401
import sbom_service.app.models.sbom_models  # noqa: F401
import vulnerability_service.app.models.vulnerability_models  # noqa: F401
import policy_service.app.models.policy_models  # noqa: F401
from zkp_service.app.core.job_lock import get_job_lock_manager, reconcile_abandoned_job
from zkp_service.app.core.queue import (
    QueueUnavailableError,
    QueuedProofTask,
    RedisJobQueue,
    get_job_queue,
    get_max_job_retries,
)
from zkp_service.app.models.zkp_models import ProofJob
from zkp_service.app.repositories.zkp_repository import ZKPRepository
from zkp_service.app.services.prover_service import ProverService
from zkp_service.app.services.v2_prover_service import V2ProverService

logger = logging.getLogger("zkp_service.worker")


def reclaim_stale_processing(
    queue: RedisJobQueue,
    db,
    *,
    processing_stale_seconds: int = 30,
    max_retries: int | None = None,
) -> int:
    """
    Reclaim stranded messages in Redis :processing list after worker crashes,
    and route malformed messages to :dead_letter.
    """
    retries_limit = get_max_job_retries() if max_retries is None else max_retries
    try:
        entries = queue.list_processing_entries()
    except QueueUnavailableError:
        return 0

    engine = db.get_bind()
    lock_mgr = get_job_lock_manager(engine)
    repo = ZKPRepository(db)
    reclaimed = 0

    for raw, task, claim_age in entries:
        if task is None:
            queue.move_to_dead_letter(raw)
            reclaimed += 1
            continue

        try:
            lock = lock_mgr.acquire_worker_lock(task.job_id)
        except RuntimeError:
            # Live worker holds the advisory lock; do not reclaim
            continue

        try:
            bind = db.get_bind() if callable(getattr(db, "get_bind", None)) else None
            if bind is not None and bind.dialect.name == "postgresql":
                db_owner_id = db.execute(
                    text("SELECT app_security.resolve_proof_job_owner(:job_id)"),
                    {"job_id": task.job_id},
                ).scalar()
                if db_owner_id is None:
                    queue.ack(raw)
                    reclaimed += 1
                    continue
                if str(db_owner_id) != str(task.user_id):
                    logger.warning(
                        "Rejecting stranded message for job %s: queued user_id=%s != db owner=%s",
                        task.job_id,
                        task.user_id,
                        db_owner_id,
                    )
                    queue.move_to_dead_letter(raw)
                    reclaimed += 1
                    continue
                set_session_tenant_user_id(db, db_owner_id)

            job = repo.get_job(task.job_id, user_id=task.user_id)
            if not job or job.status in ("completed", "failed", "execution_blocked"):
                queue.ack(raw)
                reclaimed += 1
                continue

            if claim_age is not None and claim_age < processing_stale_seconds:
                continue

            if task.attempt <= retries_limit:
                if job.status in ("assembling_witness", "running"):
                    repo.reset_job_for_retry(
                        job.id,
                        error_message=f"Recovered from crashed worker (attempt {task.attempt})",
                    )
                try:
                    queue.requeue_from_processing(task, next_attempt=task.attempt + 1)
                    logger.warning("Reclaimed stranded job %s from :processing (next attempt %d).", job.id, task.attempt + 1)
                    reclaimed += 1
                except VersionDispatchError as exc:
                    logger.error(
                        "Rejected stranded retry for job %s due to invalid protocol metadata (%s)",
                        job.id,
                        type(exc).__name__,
                    )
                    repo.update_job_status(job.id, "failed", error_message="Proof generation failed")
                    queue.move_to_dead_letter(raw)
                    reclaimed += 1
            else:
                repo.update_job_status(
                    job.id,
                    "failed",
                    error_message=f"Retry exhausted after worker crash ({task.attempt} attempt(s))",
                )
                queue.ack(raw)
                reclaimed += 1
        finally:
            clear_session_tenant_user_id(db)
            lock.release()

    return reclaimed


def recover_abandoned_jobs(
    queue: RedisJobQueue,
    db,
    *,
    pending_grace_seconds: int = 120,
    outbox_fail_timeout_seconds: int = 300,
    processing_stale_seconds: int = 30,
    max_retries: int | None = None,
) -> int:
    """
    1. Reclaim stranded Redis :processing messages safely.
    2. Outbox reconciliation: re-dispatch undispatched 'pending' DB jobs to Redis
       within outbox_fail_timeout_seconds; fail truly expired ones.
    3. Reconcile abandoned 'assembling_witness'/'running' jobs whose lock is free.
    """
    actions = reclaim_stale_processing(
        queue,
        db,
        processing_stale_seconds=processing_stale_seconds,
        max_retries=max_retries,
    )

    try:
        queued_ids = queue.list_pending_job_ids()
    except QueueUnavailableError:
        queued_ids = None

    engine = db.get_bind()
    lock_mgr = get_job_lock_manager(engine)

    bind = db.get_bind() if callable(getattr(db, "get_bind", None)) else None
    is_pg = bind is not None and bind.dialect.name == "postgresql"
    if is_pg:
        recoverable_rows = db.execute(
            text("SELECT id, user_id, status, created_at FROM app_security.list_recoverable_proof_jobs()")
        ).mappings().all()
        active_job_refs = [(row["id"], row["user_id"]) for row in recoverable_rows]
    else:
        active_jobs = (
            db.query(ProofJob)
            .filter(ProofJob.status.in_(("pending", "assembling_witness", "running")))
            .all()
        )
        active_job_refs = [(j.id, j.user_id) for j in active_jobs]

    now = datetime.now(timezone.utc)

    for job_id_val, job_owner_id in active_job_refs:
        if job_owner_id is not None:
            set_session_tenant_user_id(db, job_owner_id)
        job = db.query(ProofJob).filter(ProofJob.id == job_id_val).first()
        if not job:
            clear_session_tenant_user_id(db)
            continue
        try:
            if job.status == "pending":
                if queued_ids is None or str(job.id) in queued_ids:
                    continue

                # Undispatched pending job (e.g., API crashed after DB commit before Redis enqueue)
                age_seconds = 0.0
                if getattr(job, "created_at", None) is not None:
                    created = job.created_at
                    if created.tzinfo is None:
                        created = created.replace(tzinfo=timezone.utc)
                    age_seconds = max(0.0, (now - created).total_seconds())

                if age_seconds < outbox_fail_timeout_seconds:
                    try:
                        lock = lock_mgr.acquire_worker_lock(job.id)
                    except RuntimeError:
                        continue
                    try:
                        db.refresh(job)
                        if job.status == "pending":
                            queue.enqueue(job.id, job.user_id, attempt=1)
                            logger.info("Outbox reconciliation re-dispatched pending job %s.", job.id)
                            actions += 1
                    except QueueUnavailableError:
                        pass
                    finally:
                        lock.release()
                    continue

            if reconcile_abandoned_job(db, job, pending_grace_seconds=pending_grace_seconds):
                actions += 1
        finally:
            clear_session_tenant_user_id(db)

    return actions


def process_queued_task(
    queue: RedisJobQueue,
    task: QueuedProofTask,
    *,
    session_factory: Callable = get_session,
    prover_factory: Callable = ProverService,
    v2_prover_factory: Callable = V2ProverService,
    max_retries: int | None = None,
    stop_event: threading.Event | None = None,
) -> str:
    """
    Execute one dequeued proof task with advisory-lock exclusivity, duplicate-delivery
    protection, bounded retry handling, and graceful shutdown preservation.
    """
    retries_limit = get_max_job_retries() if max_retries is None else max_retries
    corr_token = set_correlation_id(f"job:{task.job_id}")
    db_gen = session_factory()
    db = next(db_gen)
    worker_lock = None
    try:
        engine = db.get_bind()
        lock_mgr = get_job_lock_manager(engine)
        try:
            worker_lock = lock_mgr.acquire_worker_lock(task.job_id)
        except RuntimeError:
            logger.info("Job %s already locked by another worker; skipping duplicate delivery.", task.job_id)
            try:
                queue.ack(task.raw_payload)
            except QueueUnavailableError:
                pass
            return "skipped_locked"

        bind = db.get_bind() if callable(getattr(db, "get_bind", None)) else None
        if bind is not None and bind.dialect.name == "postgresql":
            db_owner_id = db.execute(
                text("SELECT app_security.resolve_proof_job_owner(:job_id)"),
                {"job_id": task.job_id},
            ).scalar()
            if db_owner_id is None:
                logger.info("Skipping job %s (not found in PostgreSQL).", task.job_id)
                queue.ack(task.raw_payload)
                return "skipped_duplicate"
            if str(db_owner_id) != str(task.user_id):
                logger.error(
                    "Tenant ownership mismatch on queued task for job %s: payload user_id=%s != DB owner=%s",
                    task.job_id,
                    task.user_id,
                    db_owner_id,
                )
                audit_log(
                    "zkp_worker",
                    "proof_job_owner_mismatch",
                    f"Rejected tampered queued task for job {task.job_id}",
                    actor_id=str(db_owner_id),
                    tenant_id=str(db_owner_id),
                    resource_type="proof_job",
                    resource_id=str(task.job_id),
                    outcome="denied",
                    extra={"attempt": task.attempt},
                )
                queue.move_to_dead_letter(task.raw_payload)
                return "rejected_owner_mismatch"
            set_session_tenant_user_id(db, db_owner_id)
            effective_user_id = db_owner_id
        else:
            effective_user_id = task.user_id
            set_session_tenant_user_id(db, effective_user_id)

        repo = ZKPRepository(db)
        job = repo.get_job(task.job_id, user_id=effective_user_id)
        if not job or job.status != "pending":
            logger.info(
                "Skipping job %s (exists=%s, status=%s).",
                task.job_id,
                bool(job),
                getattr(job, "status", None),
            )
            queue.ack(task.raw_payload)
            return "skipped_duplicate"

        if str(job.user_id) != str(task.user_id):
            logger.error(
                "Tenant ownership mismatch on loaded job %s: payload user_id=%s != job.user_id=%s",
                task.job_id,
                task.user_id,
                job.user_id,
            )
            queue.move_to_dead_letter(task.raw_payload)
            return "rejected_owner_mismatch"

        will_retry = task.attempt <= retries_limit
        try:
            task_version = validate_protocol_version(getattr(task, "protocol_version", V1_PROTOCOL_VERSION))
            task_depth = getattr(task, "depth_class", None)
        except VersionDispatchError as exc:
            logger.error("Rejected invalid protocol metadata for job %s: %s", task.job_id, exc)
            repo.update_job_status(task.job_id, "failed", error_message="Proof generation failed")
            queue.move_to_dead_letter(task.raw_payload)
            return "rejected_invalid_version"

        def _execute_v1(_spec):
            prover = prover_factory(db)
            try:
                return prover.process_job(
                    task.job_id,
                    user_id=effective_user_id,
                    defer_terminal_failure_on_transient=will_retry,
                )
            except TypeError:
                return prover.process_job(task.job_id, user_id=effective_user_id)

        def _execute_v2(spec):
            from zkp_service.app.services.v2_witness_builder import build_v2_bundle_for_job

            if task_depth is None:
                raise VersionDispatchError(f"V2 job {task.job_id} missing required depth_class")
            bundle = build_v2_bundle_for_job(
                db,
                job,
                manifest_digest=spec.manifest_digest or "",
                explicit_depth=task_depth,
            )
            v2_prover = v2_prover_factory(db)
            return v2_prover.process_multisegment_job(
                task.job_id,
                bundle=bundle,
                user_id=effective_user_id,
            )

        try:
            spec = resolve_circuit_spec(
                protocol_version=task_version,
                segment_role="init",
                depth_class=task_depth if task_version == V2_PROTOCOL_VERSION else None,
            )
            result_job = dispatch_prove(
                spec,
                {
                    V1_PROTOCOL_VERSION: _execute_v1,
                    V2_PROTOCOL_VERSION: _execute_v2,
                },
            )
        except VersionDispatchError as exc:
            logger.error(
                "Versioned dispatch failed for job %s (version=%s, depth=%s): %s",
                task.job_id,
                task_version,
                task_depth,
                exc,
            )
            repo.update_job_status(task.job_id, "failed", error_message="Proof generation failed")
            queue.ack(task.raw_payload)
            return "failed_no_fallback"
        except Exception as exc:
            logger.error("Worker exception executing job %s (attempt %d): %s", task.job_id, task.attempt, exc)
            try:
                db.rollback()
            except Exception:
                pass
            set_session_tenant_user_id(db, effective_user_id)
            result_job = repo.get_job(task.job_id, user_id=effective_user_id)

        try:
            db.refresh(job)
        except Exception:
            pass
        current_status = getattr(result_job, "status", None) or getattr(job, "status", None)

        if stop_event is not None and stop_event.is_set() and current_status != "completed":
            if current_status in ("pending", "assembling_witness", "running"):
                repo.update_job_status(
                    task.job_id,
                    "failed",
                    error_message="Worker shutdown interrupted proof generation",
                )
                audit_log(
                    "zkp_worker",
                    "proof_job_failed",
                    f"Worker shutdown interrupted proof job {task.job_id}",
                    actor_id=str(effective_user_id),
                    tenant_id=str(effective_user_id),
                    resource_type="proof_job",
                    resource_id=str(task.job_id),
                    outcome="failure",
                    extra={"attempt": task.attempt, "reason": "worker_shutdown"},
                )
            queue.ack(task.raw_payload)
            return "interrupted"

        if current_status == "completed":
            audit_log(
                "zkp_worker",
                "proof_job_completed",
                f"Worker completed proof job {task.job_id}",
                actor_id=str(effective_user_id),
                tenant_id=str(effective_user_id),
                resource_type="proof_job",
                resource_id=str(task.job_id),
                outcome="success",
                extra={"attempt": task.attempt},
            )
            queue.ack(task.raw_payload)
            return "completed"

        # Bounded retry only if job is still non-terminal and attempts remain
        if current_status in ("pending", "assembling_witness", "running") and task.attempt <= retries_limit:
            next_attempt = task.attempt + 1
            if current_status in ("assembling_witness", "running"):
                repo.reset_job_for_retry(
                    task.job_id,
                    error_message=f"Retry scheduled after attempt {task.attempt}",
                )
            logger.warning("Re-queueing job %s for retry attempt %d/%d.", task.job_id, next_attempt, retries_limit + 1)
            try:
                queue.requeue_from_processing(task, next_attempt=next_attempt)
                return "retried"
            except VersionDispatchError as exc:
                logger.error(
                    "Rejected retry for job %s due to invalid protocol metadata (%s)",
                    task.job_id,
                    type(exc).__name__,
                )
                repo.update_job_status(task.job_id, "failed", error_message="Proof generation failed")
                queue.move_to_dead_letter(task.raw_payload)
                return "rejected_invalid_version"

        if current_status in ("pending", "assembling_witness", "running"):
            repo.update_job_status(
                task.job_id,
                "failed",
                error_message=f"Proof generation failed after {task.attempt} attempt(s)",
            )
            audit_log(
                "zkp_worker",
                "proof_job_failed",
                f"Proof job {task.job_id} failed after {task.attempt} attempt(s)",
                actor_id=str(effective_user_id),
                tenant_id=str(effective_user_id),
                resource_type="proof_job",
                resource_id=str(task.job_id),
                outcome="failure",
                extra={"attempt": task.attempt},
            )
        elif current_status in ("failed", "execution_blocked"):
            audit_log(
                "zkp_worker",
                "proof_job_failed",
                f"Proof job {task.job_id} terminated with status {current_status}",
                actor_id=str(effective_user_id),
                tenant_id=str(effective_user_id),
                resource_type="proof_job",
                resource_id=str(task.job_id),
                outcome="failure",
                extra={"attempt": task.attempt, "status": current_status},
            )
        queue.ack(task.raw_payload)
        return "failed"
    finally:
        reset_correlation_id(corr_token)
        clear_session_tenant_user_id(db)
        if worker_lock is not None:
            try:
                worker_lock.release()
            except Exception:
                pass
        try:
            next(db_gen)
        except StopIteration:
            pass
        except Exception:
            try:
                db.close()
            except Exception:
                pass


def run_worker_loop(
    *,
    queue: RedisJobQueue | None = None,
    stop_event: threading.Event | None = None,
    max_iterations: int | None = None,
) -> None:
    """Main worker loop polling Redis for proof jobs and running periodic recovery sweeps."""
    q = queue or get_job_queue()
    stop = stop_event or threading.Event()
    poll_timeout = max(1, int(os.environ.get("ZKP_WORKER_POLL_TIMEOUT", "5")))
    recovery_interval = max(5, int(os.environ.get("ZKP_RECOVERY_INTERVAL_SECONDS", "30")))
    last_recovery = 0.0
    backoff = 1.0
    iterations = 0

    if threading.current_thread() is threading.main_thread():
        def _handle_signal(signum, _frame):
            logger.info("Received signal %s; initiating graceful worker shutdown.", signum)
            stop.set()

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                signal.signal(sig, _handle_signal)

    logger.info("ZKP worker started (queue=%s, poll_timeout=%ss).", q.queue_name, poll_timeout)

    while not stop.is_set():
        if max_iterations is not None and iterations >= max_iterations:
            break
        iterations += 1

        now = time.monotonic()
        if now - last_recovery >= recovery_interval:
            db_gen = get_session()
            db = next(db_gen)
            try:
                count = recover_abandoned_jobs(q, db)
                if count:
                    logger.info("Recovery sweep performed %d action(s).", count)
            except Exception as exc:
                logger.warning("Recovery sweep failed: %s", exc)
            finally:
                try:
                    next(db_gen)
                except StopIteration:
                    pass
                except Exception:
                    db.close()
            last_recovery = now

        try:
            task = q.dequeue(timeout_seconds=poll_timeout)
            backoff = 1.0
        except QueueUnavailableError as exc:
            logger.error("Redis unavailable in worker loop: %s (retrying in %.1fs)", exc, backoff)
            stop.wait(backoff)
            backoff = min(backoff * 2.0, 30.0)
            continue

        if task is None:
            continue

        process_queued_task(q, task, stop_event=stop)

    logger.info("ZKP worker stopped cleanly.")


if __name__ == "__main__":
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    from shared.config import validate_worker_config

    validate_worker_config("zkp_worker")
    get_engine()
    run_worker_loop()
