import logging
import os
import uuid
from typing import List
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from shared.database import get_session
from shared.auth import get_current_user, require_roles
from shared.crypto.version_dispatch import (
    V2_PROTOCOL_VERSION,
    VersionDispatchError,
    resolve_circuit_spec,
    validate_protocol_version,
)
from shared.logging import audit_log
from shared.models.user import User
from shared.security import zkp_generate_rate_limiter
from zkp_service.app.core.job_lock import (
    job_lock_key,
    reconcile_abandoned_job,
)
from zkp_service.app.core.queue import QueueUnavailableError, get_job_queue
from zkp_service.app.models.zkp_models import ProofJob
from zkp_service.app.schemas.zkp_schemas import GenerateProofRequest, ProofJobResponse
from zkp_service.app.repositories.zkp_repository import ZKPRepository

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/zkp", tags=["zkp"])


def get_pending_dispatch_grace_seconds() -> int:
    raw = os.environ.get("ZKP_PENDING_DISPATCH_GRACE_SECONDS", "120").strip()
    try:
        return max(0, int(raw))
    except ValueError:
        return 120


@router.get("", response_model=List[ProofJobResponse])
def list_jobs(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    all_tenants: bool = Query(default=False, description="Admin-only: list proof jobs across all tenants"),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    if all_tenants and current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators may list proof jobs across all tenants",
        )

    if getattr(current_user, "is_active", None) is False:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated",
        )

    repo = ZKPRepository(db)
    if all_tenants and current_user.role == "admin":
        return repo.list_jobs(user_id=None, all_tenants=True, skip=skip, limit=limit)
    return repo.list_jobs(user_id=current_user.id, all_tenants=False, skip=skip, limit=limit)


@router.post("/generate", response_model=ProofJobResponse, status_code=202)
def generate_proof(
    request: GenerateProofRequest,
    http_request: Request,
    db: Session = Depends(get_session),
    current_user: User = Depends(require_roles("vendor")),
):
    """
    Create an authoritative proof job record in PostgreSQL and dispatch it to the
    durable Redis-backed worker queue. Never falls back to in-process execution.
    """
    zkp_generate_rate_limiter.check(http_request, user_id=str(current_user.id))

    try:
        protocol_version = validate_protocol_version(request.protocol_version)
        if protocol_version == V2_PROTOCOL_VERSION and request.depth_class is not None:
            resolve_circuit_spec(
                protocol_version=protocol_version,
                segment_role="init",
                depth_class=request.depth_class,
                public_input_schema_version="v2",
            )
        elif protocol_version != V2_PROTOCOL_VERSION and request.depth_class not in (None, 10):
            raise VersionDispatchError(
                f"V1 only supports fixed depth_class=10, got {request.depth_class!r}"
            )
    except VersionDispatchError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )

    engine = db.get_bind()

    # Concurrency control: serialize job creation per user within transaction boundary
    bind = getattr(db, "bind", None) or engine
    if bind and getattr(getattr(bind, "dialect", None), "name", "") == "postgresql":
        user_key = job_lock_key(current_user.id)
        db.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": user_key})

    grace_seconds = get_pending_dispatch_grace_seconds()

    # Check for existing active jobs belonging to this user
    active_jobs = (
        db.query(ProofJob)
        .filter(
            ProofJob.user_id == current_user.id,
            ProofJob.status.in_(("pending", "assembling_witness", "running")),
        )
        .all()
    )
    for active_job in active_jobs:
        reconciled = reconcile_abandoned_job(db, active_job, pending_grace_seconds=grace_seconds)
        if not reconciled:
            raise HTTPException(
                status_code=429,
                detail="A proof job is already active for this user",
            )

    new_job_id = uuid.uuid4()
    repo = ZKPRepository(db)
    job = repo.create_job(request, user_id=current_user.id, job_id=new_job_id)

    try:
        get_job_queue().enqueue(
            job.id,
            current_user.id,
            attempt=1,
            protocol_version=protocol_version,
            depth_class=request.depth_class,
        )
    except VersionDispatchError as exc:
        repo.update_job_status(job.id, "failed", error_message="Proof generation failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    except QueueUnavailableError as exc:
        logger.error("Redis queue dispatch failed for job %s: %s", job.id, exc)
        try:
            repo.update_job_status(
                job.id,
                "failed",
                error_message="Queue dispatch failed: Redis unavailable",
            )
        except Exception as update_exc:
            logger.error("Failed to mark undispatched job %s as failed: %s", job.id, update_exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Proof queue unavailable. Please retry later.",
        )

    audit_log(
        "zkp_service",
        "proof_job_submitted",
        f"Submitted proof job {job.id}",
        actor_id=str(current_user.id),
        tenant_id=str(current_user.id),
        resource_type="proof_job",
        resource_id=str(job.id),
        outcome="success",
        extra={
            "job_id": str(job.id),
            "snapshot_id": str(request.snapshot_id),
            "policy_id": str(request.policy_id),
            "protocol_version": protocol_version,
            **({"depth_class": request.depth_class} if request.depth_class is not None else {}),
        },
    )
    return job


@router.get("/jobs/{job_id}", response_model=ProofJobResponse)
def get_proof_job(
    job_id: UUID,
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """
    Retrieve the status and public artifacts of a proof job.
    - Admin: can inspect any proof job across tenants for administrative oversight.
    - Vendor: strictly limited to owned proof jobs (anti-enumeration via 404).
    - Buyer / other roles: strictly forbidden from proof job objects (HTTP 403).
    """
    if getattr(current_user, "is_active", None) is False:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated",
        )

    if current_user.role not in ("vendor", "admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Role not authorized to access proof job records",
        )

    repo = ZKPRepository(db)
    if current_user.role == "admin":
        job = repo.get_job_admin(job_id)
    else:
        job = repo.get_job(job_id, user_id=current_user.id)
    if not job:
        raise HTTPException(status_code=404, detail="Proof job not found")

    # On-demand abandoned job recovery:
    # If the caller-owned job is in an active state ('pending', 'assembling_witness', 'running'),
    # safely probe and reconcile it if its worker was abandoned.
    if job.status in ("pending", "assembling_witness", "running"):
        reconcile_abandoned_job(
            db,
            job,
            pending_grace_seconds=get_pending_dispatch_grace_seconds(),
        )
        db.refresh(job)

    return job
