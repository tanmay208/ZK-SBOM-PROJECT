import abc
import logging
from uuid import UUID
import base64
import os
import hashlib
from shared.crypto.config import get_crypto_profile
from verification_service.app.core.legacy_acir import (
    LegacyAcirVerificationError,
    LegacyAcirRuntimeError,
    StructuralRejectionError,
    RuntimeFailureError,
    EnvironmentFailureError,
    CryptographicFalseError,
    verify_bound_proof,
)

logger = logging.getLogger(__name__)

# Verifier Error Taxonomy (CRYPTOGRAPHY_RULES.md §7)
VERIFIED = "verified"
STRUCTURAL_REJECTION = "structural_rejection"
RUNTIME_FAILURE = "runtime_failure"
ENVIRONMENT_FAILURE = "environment_failure"
CRYPTOGRAPHIC_FALSE = "cryptographic_false"
PUBLIC_INPUT_MISMATCH = "public_input_mismatch"
RECORD_MISMATCH = "record_mismatch"
VERIFICATION_UNAVAILABLE = "verification_unavailable"


def _field_value(value: str | int) -> int:
    """Normalize persisted/requested field values for semantic comparison."""
    if isinstance(value, str):
        return int(value, 16) if value.startswith(("0x", "0X")) else int(value)
    return int(value)


def _public_inputs_match(
    segment,
    chunk,
    expected_sbom_root: str,
    expected_vulnerability_db_root: str,
    expected_policy_hash: str,
) -> bool:
    """Bind requested public inputs to persisted metadata, not proof-byte offsets."""
    try:
        if segment.segment_index == 0:
            return (
                _field_value(segment.global_sbom_root) == _field_value(expected_sbom_root)
                and _field_value(segment.policy_hash) == _field_value(expected_policy_hash)
            )
        if segment.segment_index == 7:
            return _field_value(segment.vulnerability_db_root) == _field_value(
                expected_vulnerability_db_root
            )
        return True
    except (TypeError, ValueError):
        logger.error(
            "Persisted public-input metadata is malformed for chunk %s segment %s",
            chunk.chunk_index,
            segment.segment_index,
        )
        return False


def _public_input_values(segment, chunk) -> list[str]:
    """Build the circuit-declared public-input vector from persisted metadata."""
    if segment.segment_index == 0:
        values = (
            segment.global_sbom_root,
            segment.policy_hash,
            chunk.chunk_index,
            chunk.components_commit,
            segment.hash_out_commit,
        )
    elif segment.segment_index == 7:
        values = (
            segment.vulnerability_db_root,
            chunk.components_commit,
            segment.hash_in_commit,
        )
    else:
        values = (
            segment.segment_index,
            chunk.components_commit,
            segment.hash_in_commit,
            segment.hash_out_commit,
        )

    try:
        return [hex(_field_value(value)) for value in values]
    except (TypeError, ValueError):
        raise ValueError(
            f"Malformed public-input metadata for chunk {chunk.chunk_index} "
            f"segment {segment.segment_index}"
        ) from None


class AbstractVerifier(abc.ABC):
    @abc.abstractmethod
    def verify(
        self,
        proof_job_id: UUID | None,
        session,
        expected_sbom_root: str | None = None,
        expected_vulnerability_db_root: str | None = None,
        expected_policy_hash: str | None = None,
    ) -> str:
        """
        Verify the 256-proof set structurally.
        """
        pass


class NoirVerifier(AbstractVerifier):
    def __init__(self):
        pass

    def verify(
        self,
        proof_job_id: UUID | None,
        session,
        expected_sbom_root: str | None = None,
        expected_vulnerability_db_root: str | None = None,
        expected_policy_hash: str | None = None,
    ) -> str:
        if not proof_job_id:
            return VERIFICATION_UNAVAILABLE

        if not expected_sbom_root or not expected_vulnerability_db_root or not expected_policy_hash:
            raise ValueError("Missing expected public inputs for ZK-002 binding")

        from zkp_service.app.models.zkp_models import ProofJob, ChunkProofSet, SegmentProof
        
        try:
            job = session.query(ProofJob).filter(ProofJob.id == proof_job_id).first()
            if not job:
                logger.error(f"Job not found: {proof_job_id}")
                return STRUCTURAL_REJECTION

            chunks = session.query(ChunkProofSet).filter(ChunkProofSet.proof_job_id == job.id).order_by(ChunkProofSet.chunk_index).all()

            # Strict explicit protocol_version dispatch — never falls back implicitly between V1 and V2.
            job_proto = getattr(job, "protocol_version", None)
            proof_art = getattr(job, "proof_artifact", None)
            proof_art_norm = proof_art.replace("\\", "/") if isinstance(proof_art, str) else ""

            if job_proto == "1.0":
                if "/v2/" in proof_art_norm or proof_art_norm.endswith("manifest.json"):
                    logger.error("Cross-version mismatch: V1 job %s references V2 artifact", job.id)
                    return STRUCTURAL_REJECTION
            elif job_proto == "2.0":
                if proof_art_norm.endswith("manifest.json") or chunks:
                    return self._verify_v2_multisegment_job(
                        job=job,
                        chunks=chunks,
                        session=session,
                        expected_sbom_root=expected_sbom_root,
                        expected_vulnerability_db_root=expected_vulnerability_db_root,
                        expected_policy_hash=expected_policy_hash,
                    )
                if proof_art_norm.endswith(".proof"):
                    return self._verify_v2_job(
                        job=job,
                        chunks=chunks,
                        expected_sbom_root=expected_sbom_root,
                        expected_vulnerability_db_root=expected_vulnerability_db_root,
                        expected_policy_hash=expected_policy_hash,
                    )
                logger.error("V2 job %s missing valid proof artifact or manifest", job.id)
                return STRUCTURAL_REJECTION
            elif job_proto is not None:
                logger.error("Unsupported protocol_version %r on job %s", job_proto, job.id)
                return STRUCTURAL_REJECTION
            elif isinstance(proof_art, str) and "/v2/" in proof_art_norm and proof_art_norm.endswith(".proof"):
                # Legacy single-segment V2 dispatch (pre-Migration 030 rows)
                return self._verify_v2_job(
                    job=job,
                    chunks=chunks,
                    expected_sbom_root=expected_sbom_root,
                    expected_vulnerability_db_root=expected_vulnerability_db_root,
                    expected_policy_hash=expected_policy_hash,
                )

            if len(chunks) != 32:
                logger.error(f"Expected 32 chunks, found {len(chunks)}")
                return STRUCTURAL_REJECTION
                
            # Archive Integrity Check with Semantic Binding (Finding D)
            if job.proof_archive_hash:
                import os
                project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
                archive_path = os.path.join(project_root, "archive", "proofs", f"{job.id}.zip")
                if not os.path.exists(archive_path):
                    legacy_path = os.path.join(project_root, "archives", "proofs", f"{job.id}.zip")
                    if os.path.exists(legacy_path):
                        archive_path = legacy_path

                # Gather authoritative hashes from DB for cross-reference
                expected_member_hashes = {}
                for chunk in chunks:
                    segs = session.query(SegmentProof).filter(SegmentProof.chunk_id == chunk.id).all()
                    for seg in segs:
                        expected_member_hashes[f"chunk_{chunk.chunk_index}_segment_{seg.segment_index}.proof"] = seg.proof_artifact_hash

                try:
                    profile = get_crypto_profile()
                    expected_manifest = {
                        "job_id": str(job.id),
                        "sbom_upload_id": str(job.sbom_upload_id),
                        "snapshot_id": str(job.snapshot_id),
                        "sbom_root": expected_sbom_root,
                        "vulnerability_db_root": expected_vulnerability_db_root,
                        "policy_hash": expected_policy_hash,
                        "profile_identity": profile.profile_name,
                        "total_chunks": 32,
                        "total_segments": 256,
                    }
                    profile.validate_proof_archive(
                        archive_path, 
                        expected_hash=job.proof_archive_hash, 
                        expected_proof_count=256,
                        expected_member_hashes=expected_member_hashes,
                        expected_manifest=expected_manifest,
                    )
                except FileNotFoundError as e:
                    logger.error(f"Proof archive missing from filesystem: {e}")
                    return ENVIRONMENT_FAILURE
                except ValueError as e:
                    logger.error(f"Archive integrity validation failed (structural): {e}")
                    return STRUCTURAL_REJECTION
                except Exception as e:
                    logger.error(f"Archive validation unexpected error: {e}")
                    return STRUCTURAL_REJECTION
                
            chunk_indices = [c.chunk_index for c in chunks]
            if chunk_indices != list(range(32)):
                logger.error("Chunk indices are not exactly 0..31 or are duplicated/reordered")
                return STRUCTURAL_REJECTION
                
            for chunk in chunks:
                if chunk.proof_job_id != job.id:
                    logger.error(f"chunk proof_job_id mismatch: {chunk.proof_job_id} != {job.id}")
                    return STRUCTURAL_REJECTION
                if chunk.total_chunks != 32:
                    logger.error(f"chunk total_chunks mismatch: {chunk.total_chunks} != 32")
                    return STRUCTURAL_REJECTION
                if chunk.component_start != chunk.chunk_index * 32:
                    logger.error(f"chunk component_start mismatch: {chunk.component_start} != {chunk.chunk_index * 32}")
                    return STRUCTURAL_REJECTION
                if chunk.component_count != 32:
                    logger.error(f"chunk component_count mismatch: {chunk.component_count} != 32")
                    return STRUCTURAL_REJECTION
                    
                if chunk.status != "completed":
                    logger.error(f"Chunk {chunk.chunk_index} is not completed")
                    return STRUCTURAL_REJECTION
                    
                segments = session.query(SegmentProof).filter(SegmentProof.chunk_id == chunk.id).order_by(SegmentProof.segment_index).all()
                if len(segments) != 8:
                    logger.error(f"Expected 8 segments for chunk {chunk.chunk_index}, found {len(segments)}")
                    return STRUCTURAL_REJECTION
                    
                segment_indices = [s.segment_index for s in segments]
                if segment_indices != list(range(8)):
                    logger.error(f"Segment indices in chunk {chunk.chunk_index} are not exactly 0..7")
                    return STRUCTURAL_REJECTION
                
                # Check components_commit equality and cross-reference constraints
                c_commit = chunk.components_commit
                for seg in segments:
                    if seg.chunk_index != chunk.chunk_index:
                        logger.error(f"Segment chunk_index ({seg.chunk_index}) mismatch parent ({chunk.chunk_index})")
                        return STRUCTURAL_REJECTION
                    if seg.total_chunks != chunk.total_chunks:
                        logger.error(f"Segment total_chunks ({seg.total_chunks}) mismatch parent ({chunk.total_chunks})")
                        return STRUCTURAL_REJECTION
                    if seg.components_commit != c_commit:
                        logger.error(f"Components commit mismatch in chunk {chunk.chunk_index} segment {seg.segment_index}")
                        return PUBLIC_INPUT_MISMATCH
                        
                    if seg.status != "completed":
                        logger.error(f"Segment {seg.segment_index} not completed")
                        return STRUCTURAL_REJECTION
                        
                    segment_name = "segment_init_32" if seg.segment_index == 0 else ("segment_final_32" if seg.segment_index == 7 else "segment_mid_32")
                    
                    profile = get_crypto_profile()
                    vk_path_win, _, _project_root_win = profile.get_artifact_paths(segment_name)
                    expected_vk_hash = profile.decomposed_artifacts[segment_name]["vk_hash"]
                        
                    if not seg.proof_artifact:
                        logger.error(f"Proof artifact missing for segment {seg.segment_index}")
                        return STRUCTURAL_REJECTION
                        
                    try:
                        proof_bytes = base64.b64decode(seg.proof_artifact, validate=True)
                    except Exception as e:
                        logger.error(f"Proof artifact base64 decode failed for segment {seg.segment_index}: {e}")
                        return STRUCTURAL_REJECTION
                    
                    actual_proof_hash = hashlib.sha256(proof_bytes).hexdigest()
                    if actual_proof_hash != seg.proof_artifact_hash:
                        logger.error(f"Proof artifact hash mismatch for segment {seg.segment_index}")
                        return STRUCTURAL_REJECTION
                        
                    try:
                        profile.validate_segment_proof(segment_name, proof_bytes)
                    except ValueError as e:
                        logger.error(f"Segment proof validation failed: {e}")
                        return STRUCTURAL_REJECTION
                        
                    if not _public_inputs_match(
                        seg,
                        chunk,
                        expected_sbom_root,
                        expected_vulnerability_db_root,
                        expected_policy_hash,
                    ):
                        return PUBLIC_INPUT_MISMATCH

                    try:
                        with open(vk_path_win, "rb") as vk_file:
                            verification_key = vk_file.read()
                    except (OSError, FileNotFoundError) as exc:
                        logger.error(f"Cannot read verification key {vk_path_win}: {exc}")
                        return ENVIRONMENT_FAILURE

                    try:
                        accepted = verify_bound_proof(
                            circuit_id=segment_name,
                            verification_key=verification_key,
                            expected_verification_key_sha256=expected_vk_hash,
                            complete_proof=proof_bytes,
                            expected_public_inputs=_public_input_values(seg, chunk),
                            timeout_seconds=profile.proof_timeout_seconds,
                        )
                    except EnvironmentFailureError as exc:
                        logger.error(
                            "Environment failure for segment %s of chunk %s: %s",
                            seg.segment_index,
                            chunk.chunk_index,
                            exc,
                        )
                        return ENVIRONMENT_FAILURE
                    except RuntimeFailureError as exc:
                        logger.error(
                            "Runtime failure for segment %s of chunk %s: %s",
                            seg.segment_index,
                            chunk.chunk_index,
                            exc,
                        )
                        return RUNTIME_FAILURE
                    except StructuralRejectionError as exc:
                        logger.error(
                            "Structural rejection for segment %s of chunk %s: %s",
                            seg.segment_index,
                            chunk.chunk_index,
                            exc,
                        )
                        return STRUCTURAL_REJECTION
                    except (LegacyAcirRuntimeError, OSError) as exc:
                        logger.error(
                            "Verifier runtime error for segment %s of chunk %s: %s",
                            seg.segment_index,
                            chunk.chunk_index,
                            exc,
                        )
                        if "timed out" in str(exc).lower():
                            return RUNTIME_FAILURE
                        return ENVIRONMENT_FAILURE
                    except (LegacyAcirVerificationError, ValueError) as exc:
                        logger.error(
                            "Bound proof verification failed structurally for segment %s of chunk %s: %s",
                            seg.segment_index,
                            chunk.chunk_index,
                            exc,
                        )
                        return STRUCTURAL_REJECTION

                    if accepted is not True:
                        logger.error(
                            "Official verifier mathematically rejected segment %s of chunk %s",
                            seg.segment_index,
                            chunk.chunk_index,
                        )
                        return CRYPTOGRAPHIC_FALSE
                        
                # Check hash linkage
                for i in range(7):
                    if segments[i].hash_out_commit != segments[i+1].hash_in_commit:
                        logger.error(f"Hash linkage broken between {i} and {i+1} in chunk {chunk.chunk_index}")
                        return PUBLIC_INPUT_MISMATCH

            return VERIFIED

        except Exception as exc:
            logger.exception("Verification failed with unexpected exception: %s", exc)
            return RUNTIME_FAILURE

    def _verify_v2_job(
        self,
        *,
        job,
        chunks,
        expected_sbom_root: str,
        expected_vulnerability_db_root: str,
        expected_policy_hash: str,
    ) -> str:
        """
        Fail-closed verification path for explicit V2 segment proof artifacts.
        Never falls back to V1. Verifies manifest/VK hashes, SHA-256 archive hash,
        commitment binding on ProofJob, proof structure/size, and delegates
        cryptographic checking to v2_verifier.verify_v2_segment_proof.
        """
        from pathlib import Path
        from shared.crypto.version_dispatch import (
            V2_PROTOCOL_VERSION,
            V2_PUBLIC_INPUT_SCHEMA_VERSION,
            V2_SEGMENT_TOPOLOGY,
            VersionDispatchError,
            resolve_circuit_spec,
            validate_proof_for_spec,
        )
        from verification_service.app.core.v2_verifier import verify_v2_segment_proof

        # Reject mixed V1/V2 job state
        if chunks:
            logger.error("Mixed V1 chunks and V2 proof artifact on job %s", job.id)
            return STRUCTURAL_REJECTION

        if getattr(job, "status", None) != "completed":
            logger.error("V2 job %s is not completed (status=%s)", job.id, getattr(job, "status", None))
            return STRUCTURAL_REJECTION

        # Verify all three persisted commitments are present and semantically match
        if not job.sbom_root or not job.vulnerability_db_root or not job.policy_hash:
            logger.error("V2 job %s missing required persisted commitments", job.id)
            return PUBLIC_INPUT_MISMATCH
        try:
            if (
                _field_value(job.sbom_root) != _field_value(expected_sbom_root)
                or _field_value(job.vulnerability_db_root) != _field_value(expected_vulnerability_db_root)
                or _field_value(job.policy_hash) != _field_value(expected_policy_hash)
            ):
                logger.error("V2 job %s persisted commitments do not match expected values", job.id)
                return PUBLIC_INPUT_MISMATCH
        except (TypeError, ValueError):
            logger.error("V2 job %s has malformed persisted commitments", job.id)
            return PUBLIC_INPUT_MISMATCH

        if not job.proof_archive_hash:
            logger.error("V2 job %s missing proof_archive_hash", job.id)
            return STRUCTURAL_REJECTION

        # Path containment check under configured V2_ARCHIVE_DIR (default /archive/v2)
        archive_base = Path(os.environ.get("V2_ARCHIVE_DIR", "/archive/v2")).resolve()
        raw_path = Path(job.proof_artifact)
        try:
            resolved_proof = raw_path.resolve()
            resolved_proof.relative_to(archive_base / str(job.id))
        except (ValueError, OSError):
            logger.error("V2 proof_artifact path outside allowed archive dir for job %s", job.id)
            return STRUCTURAL_REJECTION

        if not resolved_proof.is_file():
            logger.error("V2 proof file missing for job %s", job.id)
            return ENVIRONMENT_FAILURE

        segment_id = resolved_proof.stem
        topo = V2_SEGMENT_TOPOLOGY.get(segment_id)
        if topo is None:
            logger.error("Unknown V2 segment_id %s for job %s", segment_id, job.id)
            return STRUCTURAL_REJECTION

        job_depth_class = getattr(job, "depth_class", None)
        if topo["role"] == "init" and job_depth_class is not None:
            try:
                if int(job_depth_class) != topo["depth_class"]:
                    logger.error(
                        "V2 job %s depth_class=%s does not match segment %s (expected %s)",
                        job.id, job_depth_class, segment_id, topo["depth_class"],
                    )
                    return STRUCTURAL_REJECTION
            except (TypeError, ValueError):
                logger.error("V2 job %s has invalid depth_class=%r", job.id, job_depth_class)
                return STRUCTURAL_REJECTION

        circuits_env = os.environ.get("V2_CIRCUITS_DIR")
        project_root = Path(circuits_env).resolve().parent if circuits_env else None
        try:
            spec = resolve_circuit_spec(
                protocol_version=V2_PROTOCOL_VERSION,
                segment_role=topo["role"],
                depth_class=topo["depth_class"],
                segment_id=segment_id,
                public_input_schema_version=V2_PUBLIC_INPUT_SCHEMA_VERSION,
                project_root=project_root,
                verify_hashes=True,
            )
        except VersionDispatchError as exc:
            logger.error("V2 manifest dispatch failed for segment %s: %s", segment_id, exc)
            return STRUCTURAL_REJECTION

        proof_bytes = resolved_proof.read_bytes()
        actual_sha256 = hashlib.sha256(proof_bytes).hexdigest()
        if actual_sha256 != str(job.proof_archive_hash).strip().lower():
            logger.error("V2 proof SHA-256 mismatch for job %s", job.id)
            return STRUCTURAL_REJECTION

        try:
            validate_proof_for_spec(
                spec,
                proof_bytes,
                proof_protocol_version=V2_PROTOCOL_VERSION,
                vk_protocol_version=V2_PROTOCOL_VERSION,
                vk_sha256=spec.vk_sha256,
                public_input_schema_version="v2",
            )
        except VersionDispatchError as exc:
            logger.error("V2 proof structural validation failed for job %s: %s", job.id, exc)
            return STRUCTURAL_REJECTION

        return verify_v2_segment_proof(spec, resolved_proof)

    def _verify_v2_multisegment_job(
        self,
        *,
        job,
        chunks,
        session,
        expected_sbom_root: str,
        expected_vulnerability_db_root: str,
        expected_policy_hash: str,
    ) -> str:
        """
        Fail-closed cryptographic verification for complete multi-segment V2 jobs
        (Migration 030 ``zkp.v2_job_commitments`` + ``chunk_proof_sets`` + ``segment_proofs``
        + canonical ``manifest.json``). Never certifies a partial proof set and never
        falls back to V1.
        """
        import json
        from pathlib import Path
        from shared.crypto.v2_commitments import compute_policy_commitment_v2
        from shared.crypto.version_dispatch import (
            V2_PROTOCOL_VERSION,
            V2_PUBLIC_INPUT_SCHEMA_VERSION,
            V2_SEGMENT_TOPOLOGY,
            V2_SUPPORTED_DEPTHS,
            VersionDispatchError,
            resolve_circuit_spec,
            validate_proof_for_spec,
        )
        from verification_service.app.core.v2_verifier import verify_v2_segment_proof
        from zkp_service.app.models.zkp_models import SegmentProof, V2JobCommitment

        if getattr(job, "status", None) != "completed":
            logger.error("V2 multi-segment job %s is not completed (status=%s)", job.id, getattr(job, "status", None))
            return STRUCTURAL_REJECTION
        if getattr(job, "protocol_version", None) != V2_PROTOCOL_VERSION:
            return STRUCTURAL_REJECTION
        if getattr(job, "public_input_schema_version", None) != V2_PUBLIC_INPUT_SCHEMA_VERSION:
            return STRUCTURAL_REJECTION
        depth_class = getattr(job, "depth_class", None)
        if depth_class not in V2_SUPPORTED_DEPTHS:
            return STRUCTURAL_REJECTION

        expected_total_chunks = 1 << (depth_class - 5)
        expected_total_segments = expected_total_chunks * 8
        if job.total_chunks != expected_total_chunks or job.total_segments != expected_total_segments:
            logger.error("V2 job %s topology counts mismatch depth_class=%s", job.id, depth_class)
            return STRUCTURAL_REJECTION

        # Bind request commitments to authoritative persisted job columns (ZK-002)
        if not job.sbom_root or not job.vulnerability_db_root or not job.policy_hash:
            return PUBLIC_INPUT_MISMATCH
        try:
            if (
                _field_value(job.sbom_root) != _field_value(expected_sbom_root)
                or _field_value(job.vulnerability_db_root) != _field_value(expected_vulnerability_db_root)
                or _field_value(job.policy_hash) != _field_value(expected_policy_hash)
            ):
                return PUBLIC_INPUT_MISMATCH
        except (TypeError, ValueError):
            return PUBLIC_INPUT_MISMATCH

        jc = session.query(V2JobCommitment).filter(V2JobCommitment.proof_job_id == job.id).one_or_none()
        if jc is None:
            logger.error("V2 multi-segment job %s missing zkp.v2_job_commitments record", job.id)
            return STRUCTURAL_REJECTION
        if (
            jc.protocol_version != V2_PROTOCOL_VERSION
            or jc.public_input_schema_version != V2_PUBLIC_INPUT_SCHEMA_VERSION
            or jc.depth_class != depth_class
            or jc.total_chunks != expected_total_chunks
            or jc.total_segments != expected_total_segments
            or jc.manifest_digest != job.manifest_digest
            or str(jc.sbom_upload_id) != str(job.sbom_upload_id)
            or str(jc.snapshot_id) != str(job.snapshot_id)
            or str(jc.policy_id) != str(job.policy_id)
            or (job.user_id is not None and str(jc.user_id) != str(job.user_id))
        ):
            logger.error("V2JobCommitment metadata mismatch for job %s", job.id)
            return PUBLIC_INPUT_MISMATCH

        # Independently recompute 7-field V2 policy commitment from immutable params
        try:
            recomputed_pol = compute_policy_commitment_v2(
                policy_id_field=int(jc.policy_id_field, 16),
                revision=jc.policy_revision,
                max_cvss_int=jc.policy_max_cvss_int,
                min_coverage_pct=jc.policy_min_coverage_pct,
                allow_unscored=bool(jc.policy_allow_unscored),
                ecosystem_mask=jc.policy_ecosystem_mask,
            )
        except Exception as exc:
            logger.error("Failed to recompute V2 policy commitment for job %s: %s", job.id, exc)
            return PUBLIC_INPUT_MISMATCH
        if f"0x{recomputed_pol:064x}" != jc.policy_commitment_v2.lower():
            logger.error("V2 policy commitment mismatch for job %s", job.id)
            return PUBLIC_INPUT_MISMATCH

        # Manifest containment & SHA-256 verification
        if not job.proof_artifact or not job.proof_archive_hash:
            return STRUCTURAL_REJECTION
        archive_base = Path(os.environ.get("V2_ARCHIVE_DIR", "/archive/v2")).resolve()
        job_archive_dir = (archive_base / str(job.id)).resolve()
        try:
            manifest_path = Path(job.proof_artifact).resolve()
            manifest_path.relative_to(job_archive_dir)
        except (ValueError, OSError):
            logger.error("V2 manifest path outside allowed archive dir for job %s", job.id)
            return STRUCTURAL_REJECTION
        if manifest_path.name != "manifest.json" or not manifest_path.is_file():
            return ENVIRONMENT_FAILURE if not manifest_path.is_file() else STRUCTURAL_REJECTION

        manifest_bytes = manifest_path.read_bytes()
        if hashlib.sha256(manifest_bytes).hexdigest() != str(job.proof_archive_hash).strip().lower():
            logger.error("V2 manifest SHA-256 mismatch for job %s", job.id)
            return STRUCTURAL_REJECTION

        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except Exception:
            return STRUCTURAL_REJECTION

        if (
            manifest.get("job_id") != str(job.id)
            or manifest.get("protocol_version") != V2_PROTOCOL_VERSION
            or manifest.get("public_input_schema_version") != V2_PUBLIC_INPUT_SCHEMA_VERSION
            or manifest.get("manifest_digest") != jc.manifest_digest
            or manifest.get("depth_class") != depth_class
            or manifest.get("total_chunks") != expected_total_chunks
            or manifest.get("total_segments") != expected_total_segments
            or manifest.get("active_component_count") != jc.active_component_count
            or manifest.get("sbom_root_v2") != jc.sbom_root_v2
            or manifest.get("vulnerability_smt_root_v2") != jc.vulnerability_smt_root_v2
            or manifest.get("policy_commitment_v2") != jc.policy_commitment_v2
        ):
            logger.error("V2 manifest payload mismatch against V2JobCommitment for job %s", job.id)
            return PUBLIC_INPUT_MISMATCH

        manifest_segs = manifest.get("segments")
        if not isinstance(manifest_segs, list) or len(manifest_segs) != expected_total_segments:
            return STRUCTURAL_REJECTION
        manifest_by_key: dict[tuple[int, int], dict] = {}
        for entry in manifest_segs:
            key = (entry.get("chunk_index"), entry.get("segment_index"))
            if key in manifest_by_key:
                return STRUCTURAL_REJECTION
            manifest_by_key[key] = entry

        # Complete, unique chunk coverage 0..total_chunks-1
        if len(chunks) != expected_total_chunks:
            logger.error("Expected %d chunks for V2 job %s, found %d", expected_total_chunks, job.id, len(chunks))
            return STRUCTURAL_REJECTION
        if [c.chunk_index for c in chunks] != list(range(expected_total_chunks)):
            logger.error("V2 chunk indices missing/duplicate/out-of-order for job %s", job.id)
            return STRUCTURAL_REJECTION

        # Global off-circuit coverage check
        covered_components = sum(c.component_count for c in chunks)
        max_capacity = 1 << depth_class
        if (
            covered_components != jc.active_component_count
            or jc.active_component_count < 1
            or jc.active_component_count > max_capacity
        ):
            logger.error("V2 global component coverage mismatch for job %s", job.id)
            return PUBLIC_INPUT_MISMATCH
        coverage_pct = (covered_components * 100) // jc.active_component_count
        if coverage_pct < jc.policy_min_coverage_pct:
            return PUBLIC_INPUT_MISMATCH

        circuits_env = os.environ.get("V2_CIRCUITS_DIR")
        project_root = Path(circuits_env).resolve().parent if circuits_env else None
        spec_cache: dict[str, object] = {}

        for chunk in chunks:
            if (
                chunk.proof_job_id != job.id
                or chunk.total_chunks != expected_total_chunks
                or chunk.component_start != chunk.chunk_index * 32
                or chunk.status != "completed"
            ):
                logger.error("V2 chunk %s metadata/status invalid for job %s", chunk.chunk_index, job.id)
                return STRUCTURAL_REJECTION

            segments = (
                session.query(SegmentProof)
                .filter(SegmentProof.chunk_id == chunk.id)
                .order_by(SegmentProof.segment_index)
                .all()
            )
            if len(segments) != 8 or [s.segment_index for s in segments] != list(range(8)):
                logger.error("V2 chunk %s missing/duplicate/out-of-range segments", chunk.chunk_index)
                return STRUCTURAL_REJECTION

            prev_out = None
            for seg in segments:
                if (
                    seg.chunk_index != chunk.chunk_index
                    or seg.total_chunks != expected_total_chunks
                    or seg.status != "completed"
                ):
                    return STRUCTURAL_REJECTION
                if seg.components_commit != chunk.components_commit or not seg.components_commit:
                    logger.error("V2 components_commit mismatch at c=%s s=%s", chunk.chunk_index, seg.segment_index)
                    return PUBLIC_INPUT_MISMATCH
                if (
                    seg.global_sbom_root != jc.sbom_root_v2
                    or seg.vulnerability_db_root != jc.vulnerability_smt_root_v2
                    or seg.policy_hash != jc.policy_commitment_v2
                ):
                    logger.error("V2 cross-chunk commitment mismatch at c=%s s=%s", chunk.chunk_index, seg.segment_index)
                    return PUBLIC_INPUT_MISMATCH
                if seg.segment_index == 0:
                    if seg.hash_in_commit is not None:
                        return STRUCTURAL_REJECTION
                else:
                    if seg.hash_in_commit != prev_out:
                        logger.error("Broken V2 hash chain at c=%s s=%s", chunk.chunk_index, seg.segment_index)
                        return PUBLIC_INPUT_MISMATCH
                prev_out = seg.hash_out_commit

                expected_role = "init" if seg.segment_index == 0 else ("final" if seg.segment_index == 7 else "mid")
                expected_seg_id = f"segment_init_v2_d{depth_class}" if expected_role == "init" else f"segment_{expected_role}_v2"
                m_entry = manifest_by_key.get((chunk.chunk_index, seg.segment_index))
                if (
                    m_entry is None
                    or m_entry.get("segment_id") != expected_seg_id
                    or m_entry.get("segment_role") != expected_role
                    or m_entry.get("components_commit") != seg.components_commit
                    or m_entry.get("hash_in_commit") != seg.hash_in_commit
                    or m_entry.get("hash_out_commit") != seg.hash_out_commit
                    or m_entry.get("sha256") != seg.proof_artifact_hash
                ):
                    return PUBLIC_INPUT_MISMATCH

                expected_fname = f"chunk_{chunk.chunk_index}_segment_{seg.segment_index}.proof"
                if m_entry.get("file") != expected_fname or not seg.proof_artifact:
                    return STRUCTURAL_REJECTION
                try:
                    resolved_proof = Path(seg.proof_artifact).resolve()
                    resolved_proof.relative_to(job_archive_dir)
                except (ValueError, OSError):
                    return STRUCTURAL_REJECTION
                if resolved_proof.name != expected_fname or not resolved_proof.is_file():
                    return ENVIRONMENT_FAILURE if not resolved_proof.is_file() else STRUCTURAL_REJECTION

                spec = spec_cache.get(expected_seg_id)
                if spec is None:
                    topo = V2_SEGMENT_TOPOLOGY[expected_seg_id]
                    try:
                        spec = resolve_circuit_spec(
                            protocol_version=V2_PROTOCOL_VERSION,
                            segment_role=topo["role"],
                            depth_class=topo["depth_class"],
                            segment_id=expected_seg_id,
                            public_input_schema_version=V2_PUBLIC_INPUT_SCHEMA_VERSION,
                            project_root=project_root,
                            verify_hashes=True,
                        )
                    except VersionDispatchError as exc:
                        logger.error("V2 manifest dispatch failed for %s: %s", expected_seg_id, exc)
                        return STRUCTURAL_REJECTION
                    if spec.manifest_digest != jc.manifest_digest:
                        return PUBLIC_INPUT_MISMATCH
                    spec_cache[expected_seg_id] = spec

                proof_bytes = resolved_proof.read_bytes()
                if hashlib.sha256(proof_bytes).hexdigest() != str(seg.proof_artifact_hash).strip().lower():
                    logger.error("V2 proof SHA-256 mismatch at c=%s s=%s", chunk.chunk_index, seg.segment_index)
                    return STRUCTURAL_REJECTION
                try:
                    validate_proof_for_spec(
                        spec,
                        proof_bytes,
                        proof_protocol_version=V2_PROTOCOL_VERSION,
                        vk_protocol_version=V2_PROTOCOL_VERSION,
                        vk_sha256=spec.vk_sha256,
                        public_input_schema_version=V2_PUBLIC_INPUT_SCHEMA_VERSION,
                    )
                except VersionDispatchError as exc:
                    logger.error("V2 proof validation failed at c=%s s=%s: %s", chunk.chunk_index, seg.segment_index, exc)
                    return STRUCTURAL_REJECTION

                seg_verdict = verify_v2_segment_proof(spec, resolved_proof)
                if seg_verdict != VERIFIED:
                    logger.error("V2 cryptographic verify failed at c=%s s=%s: %s", chunk.chunk_index, seg.segment_index, seg_verdict)
                    return seg_verdict

        return VERIFIED
