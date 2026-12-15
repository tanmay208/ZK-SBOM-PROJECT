import base64
from datetime import datetime, timezone
import hashlib
import logging
from uuid import UUID

from sqlalchemy import inspect as sa_inspect
from sqlalchemy.orm import Session, joinedload, undefer

from zkp_service.app.core.checkpoint import (
    SEGMENTS_PER_CHUNK,
    expected_segment_proof_length,
    normalize_hex,
)
from zkp_service.app.models.zkp_models import ProofJob, ChunkProofSet, SegmentProof
from zkp_service.app.schemas.zkp_schemas import GenerateProofRequest

logger = logging.getLogger(__name__)


ALLOWED_JOB_TRANSITIONS: dict[str, set[str]] = {
    "pending": {"pending", "assembling_witness", "running", "failed", "execution_blocked"},
    "assembling_witness": {"assembling_witness", "running", "failed", "execution_blocked"},
    "running": {"running", "completed", "failed", "execution_blocked"},
    "completed": set(),
    "failed": set(),
    "execution_blocked": set(),
}

ALLOWED_CHUNK_TRANSITIONS: dict[str, set[str]] = {
    "pending": {"pending", "running", "failed"},
    "running": {"running", "completed", "failed"},
    "completed": set(),
    "failed": set(),
}

ALLOWED_SEGMENT_TRANSITIONS: dict[str, set[str]] = {
    "pending": {"pending", "running", "completed", "failed"},
    "running": {"running", "completed", "failed"},
    "completed": set(),
    "failed": set(),
}


class ZKPRepository:
    """
    Repository for managing ZKP generation jobs in the database.
    """

    def __init__(self, session: Session):
        self._session = session

    def create_job(
        self,
        request: GenerateProofRequest,
        user_id: UUID,
        job_id: UUID | None = None,
    ) -> ProofJob:
        """
        Create a new proof job in the database with status 'pending'.
        Enforces tenant isolation by verifying the SBOMUpload belongs to the user.
        """
        from sbom_service.app.models.sbom_models import SBOMUpload
        from vulnerability_service.app.models.vulnerability_models import VulnerabilitySnapshot
        from policy_service.app.models.policy_models import SecurityPolicy
        from fastapi import HTTPException
        
        sbom = self._session.query(SBOMUpload).filter(SBOMUpload.id == request.sbom_upload_id).first()
        if not sbom:
            raise HTTPException(status_code=404, detail="SBOM not found")
        if sbom.user_id != user_id:
            raise HTTPException(status_code=403, detail="Forbidden: You do not own this SBOM")

        snapshot = self._session.query(VulnerabilitySnapshot).filter(VulnerabilitySnapshot.id == request.snapshot_id).first()
        if not snapshot:
            raise HTTPException(status_code=404, detail="Snapshot not found")
        if snapshot.status != "frozen":
            raise HTTPException(status_code=400, detail="Snapshot is not frozen")
        from vulnerability_service.app.core.snapshot_expiry import is_snapshot_expired
        if is_snapshot_expired(snapshot):
            raise HTTPException(status_code=400, detail="Snapshot is expired and cannot be used for proving")

        policy = self._session.query(SecurityPolicy).filter(SecurityPolicy.id == request.policy_id).first()
        if not policy:
            raise HTTPException(status_code=404, detail="Policy not found")
        if getattr(policy, "is_active", 0) != 1:
            raise HTTPException(status_code=400, detail="Policy is not active")

        job_kwargs = {
            "sbom_upload_id": request.sbom_upload_id,
            "snapshot_id": request.snapshot_id,
            "policy_id": request.policy_id,
            "status": "pending",
            "user_id": user_id,
        }
        if job_id is not None:
            job_kwargs["id"] = job_id

        job = ProofJob(**job_kwargs)
        self._session.add(job)
        self._session.commit()
        self._session.refresh(job)
        return job

    def _resolve_scoped_user_id(self, user_id: UUID | None) -> UUID | None:
        if user_id is not None:
            return user_id
        session_uid = getattr(self._session, "info", {}).get("tenant_user_id")
        if session_uid:
            return UUID(str(session_uid))
        return None

    def get_job(
        self,
        job_id: UUID,
        user_id: UUID | None = None,
        *,
        allow_unscoped: bool = False,
    ) -> ProofJob | None:
        """
        Retrieve a proof job by its ID, strictly scoped to its owner unless
        ``allow_unscoped=True`` is explicitly passed by an internal/admin path.
        """
        effective_user_id = user_id if allow_unscoped else self._resolve_scoped_user_id(user_id)
        if effective_user_id is None and not allow_unscoped:
            logger.warning("Blocked unscoped get_job(%s) call without user_id", job_id)
            return None
        query = self._session.query(ProofJob).filter(ProofJob.id == job_id)
        if effective_user_id is not None:
            query = query.filter(ProofJob.user_id == effective_user_id)
        return query.first()

    def get_job_admin(self, job_id: UUID) -> ProofJob | None:
        """Explicit administrative/internal lookup for a proof job."""
        return self.get_job(job_id, allow_unscoped=True)

    def list_jobs(
        self,
        user_id: UUID | None = None,
        all_tenants: bool = False,
        skip: int = 0,
        limit: int = 50,
    ) -> list[ProofJob]:
        """
        List proof jobs ordered by creation time descending.
        If all_tenants is False, results are strictly scoped to user_id.
        """
        query = self._session.query(ProofJob)
        if not all_tenants:
            if user_id is None:
                return []
            query = query.filter(ProofJob.user_id == user_id)
        elif user_id is not None:
            query = query.filter(ProofJob.user_id == user_id)

        return (
            query.order_by(ProofJob.created_at.desc())
            .offset(skip)
            .limit(limit)
            .all()
        )

    def update_job_status(
        self,
        job_id: UUID,
        status: str,
        sbom_root: str | None = None,
        vulnerability_db_root: str | None = None,
        policy_hash: str | None = None,
        proof_artifact: str | None = None,
        proof_archive_hash: str | None = None,
        error_message: str | None = None,
    ) -> ProofJob | None:
        """
        Update the status and artifacts of a proof job.
        Enforces state-machine invariants:
        - Rejects transitions out of terminal states ('completed', 'failed', 'execution_blocked').
        - Rejects invalid backward transitions.
        - Fails closed with ValueError on illegal transitions.
        If the status represents a final state, completed_at timestamp is automatically set.
        """
        job = self.get_job(job_id, allow_unscoped=True)
        if not job:
            return None

        allowed = ALLOWED_JOB_TRANSITIONS.get(job.status, set())
        if status not in allowed:
            raise ValueError(
                f"Illegal proof job transition from '{job.status}' to '{status}' for job {job_id}"
            )

        job.status = status

        if sbom_root is not None:
            job.sbom_root = sbom_root
        if vulnerability_db_root is not None:
            job.vulnerability_db_root = vulnerability_db_root
        if policy_hash is not None:
            job.policy_hash = policy_hash
        if proof_artifact is not None:
            job.proof_artifact = proof_artifact
        if proof_archive_hash is not None:
            job.proof_archive_hash = proof_archive_hash
        if error_message is not None:
            job.error_message = error_message

        if status in ["completed", "failed", "execution_blocked"]:
            job.completed_at = datetime.now(timezone.utc)

        self._session.commit()
        self._session.refresh(job)
        return job

    def reset_job_for_retry(self, job_id: UUID, *, error_message: str | None = None) -> ProofJob | None:
        """Reset an interrupted non-terminal job back to 'pending' for bounded worker retry."""
        job = self.get_job(job_id, allow_unscoped=True)
        if not job:
            return None
        if job.status in ("completed", "failed", "execution_blocked"):
            raise ValueError(f"Cannot reset terminal proof job {job_id} (status={job.status})")
        job.status = "pending"
        job.completed_at = None
        if error_message is not None:
            job.error_message = error_message
        self._session.commit()
        self._session.refresh(job)
        return job

    def _has_chunk_checkpoint_columns(self) -> bool:
        """Return True if the active database schema has Phase 2B chunk checkpoint columns."""
        try:
            bind = self._session.get_bind()
            if bind is None:
                return False
            inspector = sa_inspect(bind)
            tbl = ChunkProofSet.__table__
            cols = {c["name"] for c in inspector.get_columns(tbl.name, schema=tbl.schema)}
            return "checkpoint_digest" in cols and "verified_at" in cols
        except Exception:
            return False

    def get_job_with_chunks(
        self,
        job_id: UUID,
        user_id: UUID | None = None,
        *,
        allow_unscoped: bool = False,
    ) -> ProofJob | None:
        """Retrieve a proof job with its chunks and segments eagerly loaded, scoped to owner."""
        effective_user_id = user_id if allow_unscoped else self._resolve_scoped_user_id(user_id)
        if effective_user_id is None and not allow_unscoped:
            logger.warning("Blocked unscoped get_job_with_chunks(%s) call without user_id", job_id)
            return None
        chunk_loader = joinedload(ProofJob.chunks)
        if self._has_chunk_checkpoint_columns():
            chunk_loader = (
                chunk_loader.undefer(ChunkProofSet.checkpoint_digest)
                .undefer(ChunkProofSet.verified_at)
            )
        query = self._session.query(ProofJob).options(
            chunk_loader.joinedload(ChunkProofSet.segments)
        ).filter(ProofJob.id == job_id)
        if effective_user_id is not None:
            query = query.filter(ProofJob.user_id == effective_user_id)
        return query.first()

    def ensure_chunks_and_segments(
        self,
        proof_job_id: UUID,
        chunks_data: list[dict],
        segments_per_chunk: int = 8,
        user_id: UUID | None = None,
    ) -> list[ChunkProofSet]:
        """
        Idempotently ensure chunk and segment rows exist for a proof job.

        On a fresh job, delegates to atomic batch creation. On a resumed job,
        preserves all existing chunks and checkpoints cleanly without recreating
        duplicate rows.
        """
        job = self.get_job(proof_job_id, user_id=user_id)
        if not job:
            raise ValueError(f"Proof job {proof_job_id} not found for owner context")

        existing = (
            self._session.query(ChunkProofSet)
            .filter(ChunkProofSet.proof_job_id == proof_job_id)
            .order_by(ChunkProofSet.chunk_index)
            .all()
        )
        if not existing:
            return self.create_chunks_and_segments_batch(
                proof_job_id=proof_job_id,
                chunks_data=chunks_data,
                segments_per_chunk=segments_per_chunk,
            )

        by_idx = {c.chunk_index: c for c in existing}
        try:
            repaired = False
            for item in chunks_data:
                idx = item["chunk_index"]
                chunk = by_idx.get(idx)
                if chunk is None:
                    chunk = ChunkProofSet(
                        proof_job_id=proof_job_id,
                        chunk_index=idx,
                        total_chunks=item["total_chunks"],
                        component_start=item["component_start"],
                        component_count=item["component_count"],
                        components_commit=item["components_commit"],
                        status="pending",
                    )
                    self._session.add(chunk)
                    self._session.flush()
                    by_idx[idx] = chunk
                    repaired = True

                seg_indices = {s.segment_index for s in chunk.segments}
                for seg_idx in range(segments_per_chunk):
                    if seg_idx not in seg_indices:
                        self._session.add(
                            SegmentProof(
                                chunk_id=chunk.id,
                                chunk_index=idx,
                                total_chunks=item["total_chunks"],
                                segment_index=seg_idx,
                                status="pending",
                            )
                        )
                        repaired = True
            if repaired:
                self._session.flush()
                self._session.commit()
        except Exception:
            self._session.rollback()
            raise

        return [by_idx[i] for i in sorted(by_idx)]

    def save_chunk_checkpoint(
        self,
        *,
        proof_job_id: UUID,
        chunk_id: UUID,
        segment_results: list[dict],
        checkpoint_digest: str,
        user_id: UUID | None = None,
        verified_at: datetime | None = None,
    ) -> ChunkProofSet:
        """
        Atomically persist all 8 segment proofs and mark the chunk checkpoint completed
        within a single database transaction.

        Guarantees that no partial segment proof set leaves a chunk marked complete and
        that retries after transient errors are safe and idempotent.
        """
        if len(segment_results) != SEGMENTS_PER_CHUNK:
            raise ValueError(
                f"Cannot checkpoint incomplete chunk {chunk_id}: expected {SEGMENTS_PER_CHUNK} segments, got {len(segment_results)}"
            )

        by_seg_idx: dict[int, dict] = {}
        for item in segment_results:
            seg_idx = item.get("seg_idx")
            if not isinstance(seg_idx, int) or seg_idx < 0 or seg_idx >= SEGMENTS_PER_CHUNK or seg_idx in by_seg_idx:
                raise ValueError(f"Invalid or duplicate segment index in checkpoint payload: {seg_idx}")
            artifact = item.get("proof_artifact")
            proof_hash = item.get("proof_hash")
            if not isinstance(artifact, str) or not artifact or not proof_hash:
                raise ValueError(f"Missing proof artifact or hash for segment {seg_idx}")
            try:
                raw_bytes = base64.b64decode(artifact, validate=True)
            except Exception as exc:
                raise ValueError(f"Invalid base64 artifact for segment {seg_idx}") from exc
            if len(raw_bytes) != expected_segment_proof_length(seg_idx):
                raise ValueError(f"Unexpected proof byte length {len(raw_bytes)} for segment {seg_idx}")
            if hashlib.sha256(raw_bytes).hexdigest() != proof_hash:
                raise ValueError(f"Proof hash mismatch for segment {seg_idx}")
            by_seg_idx[seg_idx] = item

        for i in range(SEGMENTS_PER_CHUNK - 1):
            if normalize_hex(by_seg_idx[i]["hash_out_hex"]) != normalize_hex(by_seg_idx[i + 1]["hash_in_hex"]):
                raise ValueError(f"Broken hash chain between segments {i} and {i + 1}")

        supports_cols = self._has_chunk_checkpoint_columns()
        now_utc = verified_at or datetime.now(timezone.utc)

        try:
            job = self.get_job(proof_job_id, user_id=user_id)
            if not job:
                raise ValueError(f"Proof job {proof_job_id} not found for tenant context")
            if job.status in ("completed", "failed", "execution_blocked"):
                raise ValueError(f"Cannot checkpoint chunk on terminal job {proof_job_id} ({job.status})")

            chunk = (
                self._session.query(ChunkProofSet)
                .filter(ChunkProofSet.id == chunk_id, ChunkProofSet.proof_job_id == proof_job_id)
                .first()
            )
            if not chunk:
                raise ValueError(f"Chunk {chunk_id} not found under job {proof_job_id}")

            segs_by_idx = {s.segment_index: s for s in chunk.segments}
            if len(segs_by_idx) != SEGMENTS_PER_CHUNK:
                raise ValueError(f"Chunk {chunk_id} lacks complete 8-segment rows")

            expected_comp_commit = normalize_hex(by_seg_idx[0]["comp_commit_hex"])
            if chunk.components_commit and normalize_hex(chunk.components_commit) != expected_comp_commit:
                raise ValueError(f"Chunk {chunk_id} components_commit mismatch")

            if chunk.status == "completed":
                existing_digest = getattr(chunk, "checkpoint_digest", None) if supports_cols else checkpoint_digest
                all_match = (not supports_cols or existing_digest == checkpoint_digest) and all(
                    segs_by_idx[idx].status == "completed"
                    and segs_by_idx[idx].proof_artifact_hash == by_seg_idx[idx]["proof_hash"]
                    for idx in range(SEGMENTS_PER_CHUNK)
                )
                if all_match:
                    return chunk
                raise ValueError(f"Conflicting checkpoint attempt on already completed chunk {chunk_id}")

            allowed_chunk = ALLOWED_CHUNK_TRANSITIONS.get(chunk.status, set())
            if "completed" not in allowed_chunk:
                raise ValueError(
                    f"Illegal chunk transition from '{chunk.status}' to 'completed' for chunk {chunk_id}"
                )

            for idx in range(SEGMENTS_PER_CHUNK):
                seg_row = segs_by_idx[idx]
                item = by_seg_idx[idx]
                if seg_row.id != item["seg_id"]:
                    raise ValueError(f"Segment ID mismatch for segment {idx} in chunk {chunk_id}")
                allowed_seg = ALLOWED_SEGMENT_TRANSITIONS.get(seg_row.status, set())
                if "completed" not in allowed_seg:
                    raise ValueError(
                        f"Illegal segment transition from '{seg_row.status}' to 'completed' for segment {seg_row.id}"
                    )
                seg_row.status = "completed"
                seg_row.proof_artifact = item["proof_artifact"]
                seg_row.proof_artifact_hash = item["proof_hash"]
                seg_row.components_commit = item["comp_commit_hex"]
                seg_row.hash_in_commit = item["hash_in_hex"]
                seg_row.hash_out_commit = item["hash_out_hex"]
                if item.get("sbom_root"):
                    seg_row.global_sbom_root = item["sbom_root"]
                if item.get("vul_db_root"):
                    seg_row.vulnerability_db_root = item["vul_db_root"]
                if item.get("policy_hash"):
                    seg_row.policy_hash = item["policy_hash"]
                seg_row.completed_at = now_utc

            chunk.status = "completed"
            if supports_cols:
                chunk.checkpoint_digest = checkpoint_digest
                chunk.verified_at = now_utc

            self._session.flush()
            self._session.commit()
            self._session.refresh(chunk)
            return chunk
        except Exception:
            self._session.rollback()
            raise

    def prepare_chunk_for_recompute(
        self,
        *,
        proof_job_id: UUID,
        chunk_id: UUID,
        reason: str,
        expected_components_commit: str | None = None,
        user_id: UUID | None = None,
    ) -> ChunkProofSet:
        """
        Reset an incomplete, failed, or invalidated chunk and all 8 child segments
        transactionally back to clean recompute state while preserving all sibling chunks.
        """
        supports_cols = self._has_chunk_checkpoint_columns()
        try:
            job = self.get_job(proof_job_id, user_id=user_id)
            if not job:
                raise ValueError(f"Proof job {proof_job_id} not found for owner context")
            if job.status in ("completed", "failed", "execution_blocked"):
                raise ValueError(f"Cannot reset chunk on terminal proof job {proof_job_id} ({job.status})")

            chunk = (
                self._session.query(ChunkProofSet)
                .filter(ChunkProofSet.id == chunk_id, ChunkProofSet.proof_job_id == proof_job_id)
                .first()
            )
            if not chunk:
                raise ValueError(f"Chunk {chunk_id} not found under job {proof_job_id}")

            logger.warning(
                "Invalidating/resetting chunk %d of job %s for recomputation (%s).",
                chunk.chunk_index,
                proof_job_id,
                reason,
            )
            chunk.status = "running"
            if expected_components_commit is not None:
                chunk.components_commit = expected_components_commit
            if supports_cols:
                chunk.checkpoint_digest = None
                chunk.verified_at = None

            for seg in chunk.segments:
                seg.status = "pending"
                seg.proof_artifact = None
                seg.proof_artifact_hash = None
                seg.components_commit = None
                seg.hash_in_commit = None
                seg.hash_out_commit = None
                seg.global_sbom_root = None
                seg.vulnerability_db_root = None
                seg.policy_hash = None
                seg.completed_at = None

            self._session.flush()
            self._session.commit()
            self._session.refresh(chunk)
            return chunk
        except Exception:
            self._session.rollback()
            raise

    def create_chunks_and_segments_batch(
        self,
        proof_job_id: UUID,
        chunks_data: list[dict],
        segments_per_chunk: int = 8,
    ) -> list[ChunkProofSet]:
        """
        Atomically create the complete chunk and segment topology for a proof job
        in a single database transaction.

        If any error occurs before commit, the entire transaction is rolled back,
        ensuring no orphaned or partial chunk/segment records remain.
        """
        created_chunks: list[ChunkProofSet] = []
        try:
            for item in chunks_data:
                chunk = ChunkProofSet(
                    proof_job_id=proof_job_id,
                    chunk_index=item["chunk_index"],
                    total_chunks=item["total_chunks"],
                    component_start=item["component_start"],
                    component_count=item["component_count"],
                    components_commit=item["components_commit"],
                    status="pending",
                )
                self._session.add(chunk)
                # Flush to assign chunk.id for foreign-key referencing segment records
                self._session.flush()

                for seg_idx in range(segments_per_chunk):
                    seg = SegmentProof(
                        chunk_id=chunk.id,
                        chunk_index=item["chunk_index"],
                        total_chunks=item["total_chunks"],
                        segment_index=seg_idx,
                        status="pending",
                    )
                    self._session.add(seg)

                created_chunks.append(chunk)

            # Flush all pending segments and commit the entire batch atomically
            self._session.flush()
            self._session.commit()

            for chunk in created_chunks:
                self._session.refresh(chunk)

            return created_chunks
        except Exception:
            self._session.rollback()
            raise

    def create_chunk(self, proof_job_id: UUID, chunk_index: int, total_chunks: int, component_start: int, component_count: int, components_commit: str) -> ChunkProofSet:
        chunk = ChunkProofSet(
            proof_job_id=proof_job_id,
            chunk_index=chunk_index,
            total_chunks=total_chunks,
            component_start=component_start,
            component_count=component_count,
            components_commit=components_commit,
            status="pending"
        )
        self._session.add(chunk)
        self._session.commit()
        self._session.refresh(chunk)
        return chunk

    def update_chunk_status(self, chunk_id: UUID, status: str) -> None:
        chunk = self._session.query(ChunkProofSet).filter(ChunkProofSet.id == chunk_id).first()
        if chunk:
            allowed = ALLOWED_CHUNK_TRANSITIONS.get(chunk.status, set())
            if status not in allowed:
                raise ValueError(
                    f"Illegal chunk transition from '{chunk.status}' to '{status}' for chunk {chunk_id}"
                )
            chunk.status = status
            self._session.commit()

    def create_segment(self, chunk_id: UUID, chunk_index: int, total_chunks: int, segment_index: int) -> SegmentProof:
        seg = SegmentProof(
            chunk_id=chunk_id,
            chunk_index=chunk_index,
            total_chunks=total_chunks,
            segment_index=segment_index,
            status="pending"
        )
        self._session.add(seg)
        self._session.commit()
        self._session.refresh(seg)
        return seg

    def update_segment_artifact(self, segment_id: UUID, status: str, proof_artifact: str, proof_artifact_hash: str, 
                                components_commit: str, hash_in_commit: str, hash_out_commit: str,
                                global_sbom_root: str | None = None, vulnerability_db_root: str | None = None,
                                policy_hash: str | None = None) -> None:
        seg = self._session.query(SegmentProof).filter(SegmentProof.id == segment_id).first()
        if seg:
            allowed = ALLOWED_SEGMENT_TRANSITIONS.get(seg.status, set())
            if status not in allowed:
                raise ValueError(
                    f"Illegal segment transition from '{seg.status}' to '{status}' for segment {segment_id}"
                )
            seg.status = status
            seg.proof_artifact = proof_artifact
            seg.proof_artifact_hash = proof_artifact_hash
            seg.components_commit = components_commit
            seg.hash_in_commit = hash_in_commit
            seg.hash_out_commit = hash_out_commit
            if global_sbom_root: seg.global_sbom_root = global_sbom_root
            if vulnerability_db_root: seg.vulnerability_db_root = vulnerability_db_root
            if policy_hash: seg.policy_hash = policy_hash
            
            if status in ["completed", "failed"]:
                seg.completed_at = datetime.now(timezone.utc)
            self._session.commit()
