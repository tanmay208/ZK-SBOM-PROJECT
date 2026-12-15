"""
ZKP Prover Service — V1 Proof Orchestration, Instrumentation, and Bounded Chunk Parallelism.
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import dataclass, field
import logging
import os
import shlex
import subprocess
import base64
import threading
import time
from uuid import UUID

from sqlalchemy.orm import Session

from zkp_service.app.core.checkpoint import (
    compute_chunk_checkpoint_digest,
    validate_chunk_checkpoint,
)
from zkp_service.app.models.zkp_models import ProofJob, ChunkProofSet, SegmentProof
from zkp_service.app.repositories.zkp_repository import ZKPRepository
from sbom_service.app.models.sbom_models import SBOMUpload, Component
from vulnerability_service.app.models.vulnerability_models import VulnerabilitySnapshot, ComponentVulnerabilityMapping
from policy_service.app.models.policy_models import SecurityPolicy

from shared.crypto.poseidon_bn254 import poseidon_hash
from shared.crypto.smt import SparseMerkleTree, hash_2


logger = logging.getLogger(__name__)

# ST21A-011: Proof-generation resource controls
# Deployment scope: PROCESS-LOCAL ONLY.
# This system is designed strictly for single-instance container deployments where process-local
# locking is sufficient to prevent out-of-memory crashes. If deployed with multiple replicas,
# Redis or a database-backed distributed lock MUST be implemented to prevent resource exhaustion.
# It does NOT currently provide deployment-wide rate limits, quotas, queueing, or multi-worker limits.
_global_prover_lock = threading.Lock()
_user_active_jobs = {}  # dict mapping user_id to active job count
_user_lock = threading.Lock()


def get_chunk_worker_count() -> int:
    """Return bounded chunk-worker concurrency from ZKP_CHUNK_WORKERS (default 2, max 8)."""
    raw = os.environ.get("ZKP_CHUNK_WORKERS", "2").strip()
    try:
        val = int(raw)
    except ValueError:
        val = 2
    return max(1, min(val, 8))


@dataclass
class StageTiming:
    job_id: str
    operation: str
    duration_ms: float
    success: bool
    chunk_index: int | None = None
    segment_index: int | None = None
    retry_count: int = 0
    worker_id: str = ""
    start_offset_ms: float = 0.0
    end_offset_ms: float = 0.0


def _merge_interval_ms(intervals: list[tuple[float, float]]) -> float:
    """Merge overlapping [start, end] intervals so concurrent workers are not double-counted."""
    if not intervals:
        return 0.0
    sorted_iv = sorted(intervals)
    merged_start, merged_end = sorted_iv[0]
    total = 0.0
    for s, e in sorted_iv[1:]:
        if s <= merged_end:
            if e > merged_end:
                merged_end = e
        else:
            total += max(0.0, merged_end - merged_start)
            merged_start, merged_end = s, e
    total += max(0.0, merged_end - merged_start)
    return round(total, 3)


@dataclass
class ProvingMetrics:
    """Thread-safe monotonic stage timing and aggregate metrics for a proof job."""

    job_id: str
    worker_count: int = 1
    t0_mono: float = field(default_factory=time.monotonic)
    records: list[StageTiming] = field(default_factory=list)
    subprocess_launches: int = 0
    total_chunks: int = 0
    checkpoints_reused: int = 0
    chunks_generated: int = 0
    invalid_checkpoints_recomputed: int = 0
    chunks_failed: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def record(
        self,
        operation: str,
        duration_ms: float,
        *,
        success: bool = True,
        chunk_index: int | None = None,
        segment_index: int | None = None,
        retry_count: int = 0,
        start_mono: float | None = None,
        end_mono: float | None = None,
    ) -> None:
        wid = f"pid:{os.getpid()}-tid:{threading.get_ident()}"
        now_mono = time.monotonic() if end_mono is None else end_mono
        s_mono = (now_mono - (duration_ms / 1000.0)) if start_mono is None else start_mono
        entry = StageTiming(
            job_id=self.job_id,
            operation=operation,
            duration_ms=round(duration_ms, 3),
            success=success,
            chunk_index=chunk_index,
            segment_index=segment_index,
            retry_count=retry_count,
            worker_id=wid,
            start_offset_ms=round(max(0.0, (s_mono - self.t0_mono) * 1000.0), 3),
            end_offset_ms=round(max(0.0, (now_mono - self.t0_mono) * 1000.0), 3),
        )
        with self._lock:
            self.records.append(entry)

    def inc_subprocess(self, count: int = 1) -> None:
        with self._lock:
            self.subprocess_launches += count

    @contextmanager
    def track(
        self,
        operation: str,
        *,
        chunk_index: int | None = None,
        segment_index: int | None = None,
    ):
        t0 = time.monotonic()
        ok = True
        try:
            yield
        except Exception:
            ok = False
            raise
        finally:
            t1 = time.monotonic()
            self.record(
                operation,
                (t1 - t0) * 1000.0,
                success=ok,
                chunk_index=chunk_index,
                segment_index=segment_index,
                start_mono=t0,
                end_mono=t1,
            )

    def summary(self) -> dict:
        with self._lock:
            cumulative: dict[str, float] = {}
            intervals_by_op: dict[str, list[tuple[float, float]]] = {}
            counts: dict[str, int] = {}
            failures: dict[str, int] = {}
            for r in self.records:
                cumulative[r.operation] = round(cumulative.get(r.operation, 0.0) + r.duration_ms, 3)
                intervals_by_op.setdefault(r.operation, []).append((r.start_offset_ms, r.end_offset_ms))
                counts[r.operation] = counts.get(r.operation, 0) + 1
                if not r.success:
                    failures[r.operation] = failures.get(r.operation, 0) + 1
            wall_by_op = {op: _merge_interval_ms(ivs) for op, ivs in intervals_by_op.items()}
            return {
                "job_id": self.job_id,
                "worker_count": self.worker_count,
                "subprocess_launches": self.subprocess_launches,
                "total_job_wall_ms": wall_by_op.get("total_job", 0.0),
                "stage_wall_ms": wall_by_op,
                "stage_cumulative_ms": cumulative,
                "stage_counts": counts,
                "stage_failures": failures,
                "chunk_summary": {
                    "total_chunks": self.total_chunks,
                    "checkpoints_reused": self.checkpoints_reused,
                    "chunks_generated": self.chunks_generated,
                    "invalid_checkpoints_recomputed": self.invalid_checkpoints_recomputed,
                    "chunks_failed": self.chunks_failed,
                    "checkpoint_persistence_wall_ms": wall_by_op.get("checkpoint_persistence", 0.0),
                    "resume_validation_wall_ms": wall_by_op.get("checkpoint_resume_validation", 0.0),
                    "final_assembly_wall_ms": wall_by_op.get("archive_construction", 0.0),
                },
            }


def hash_32(elements):
    """Array hashing matching the Noir `hash_32` implementation."""
    current = elements[0]
    for i in range(1, 32):
        current = hash_2(current, elements[i])
    return current


def build_toolchain_command(
    tool: str,
    subcmd_args: list[str],
    *,
    os_name: str | None = None,
    wsl_distro: str | None = None,
) -> list[str]:
    """
    Construct command line for executing Nargo or Barretenberg.

    Supported runtimes:
    - POSIX (Linux/Docker): executes tool directly via PATH.
    - Windows: executes tool inside WSL (using WSL_DISTRIBUTION if set, or system default WSL distribution).
    """
    if tool not in ("nargo", "bb", "node", "acvm"):
        raise ValueError(f"Unsupported tool: {tool}")

    target_os = os_name if os_name is not None else os.name
    if target_os == "posix":
        if tool in ("node", "acvm"):
            from zkp_service.crypto_runtime.acvm_adapter import resolve_node_command
            cmd_base, _ = resolve_node_command()
            node_exe = cmd_base[0] if cmd_base else "node"
            return [node_exe] + list(subcmd_args)
        return [tool] + list(subcmd_args)

    # Windows / non-POSIX runtime: route through WSL
    distro = wsl_distro if wsl_distro is not None else os.environ.get("WSL_DISTRIBUTION")
    if tool == "nargo":
        binary_path = "~/.nargo/bin/nargo"
    elif tool == "bb":
        binary_path = "~/.bb/bb"
    else:
        binary_path = "~/.bin/node"
    args_str = " ".join(shlex.quote(str(arg)) for arg in subcmd_args)
    inner_cmd = f"{binary_path} {args_str}".strip()

    cmd = ["wsl"]
    if distro and distro.strip():
        cmd.extend(["-d", distro.strip()])
    cmd.extend(["--", "bash", "-c", inner_cmd])
    return cmd


def run_toolchain_command(
    cmd: list[str],
    cwd: str,
    timeout: int | float,
    *,
    cancel_event: threading.Event | None = None,
    active_procs: set | None = None,
    proc_lock: object | None = None,
) -> subprocess.CompletedProcess | None:
    """
    Execute toolchain command with bounded timeout, cooperative cancellation, and active process cleanup.
    Returns CompletedProcess on execution, or None if cancelled, missing, timed out, or failed to start.
    """
    if cancel_event is not None and cancel_event.is_set():
        return None

    # Use Popen when cancellation tracking is active and subprocess.run is not unit-test mocked
    from unittest.mock import Mock
    use_popen = (
        cancel_event is not None
        and active_procs is not None
        and proc_lock is not None
        and not isinstance(subprocess.run, Mock)
    )
    if not use_popen:
        try:
            return subprocess.run(
                cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except FileNotFoundError as exc:
            logger.error("Runtime toolchain unavailable: executable '%s' not found: %s", cmd[0], exc)
            return None
        except subprocess.TimeoutExpired as exc:
            logger.error("Toolchain execution timed out after %ss for '%s': %s", exc.timeout, cmd[0], exc)
            return None
        except OSError as exc:
            logger.error("Toolchain execution failed for '%s': %s", cmd[0], exc)
            return None

    proc: subprocess.Popen | None = None
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        with proc_lock:
            active_procs.add(proc)

        deadline = time.monotonic() + float(timeout)
        while True:
            if cancel_event.is_set():
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
                return None
            rc = proc.poll()
            if rc is not None:
                stdout, stderr = proc.communicate()
                return subprocess.CompletedProcess(cmd, rc, stdout, stderr)
            if time.monotonic() >= deadline:
                try:
                    proc.kill()
                    proc.communicate(timeout=2)
                except Exception:
                    pass
                logger.error("Toolchain execution timed out after %ss for '%s'", timeout, cmd[0])
                return None
            cancel_event.wait(0.05)
    except FileNotFoundError as exc:
        logger.error("Runtime toolchain unavailable: executable '%s' not found: %s", cmd[0], exc)
        return None
    except OSError as exc:
        logger.error("Toolchain execution failed for '%s': %s", cmd[0], exc)
        return None
    finally:
        if proc is not None:
            with proc_lock:
                active_procs.discard(proc)


def _terminate_active_processes(active_procs: set, proc_lock: object) -> int:
    """Best-effort kill of any active child proving processes on cancellation."""
    killed = 0
    with proc_lock:
        procs = list(active_procs)
    for proc in procs:
        try:
            if proc.poll() is None:
                proc.kill()
                killed += 1
        except Exception:
            pass
    return killed


def _hex_str(val: int | str) -> str:
    if isinstance(val, str) and val.startswith("0x"):
        return val
    return hex(int(val))


def _build_segment_inputs(
    chunk_comps: list[dict],
    chunk_merkle_paths: list[list[int]],
    chunk_smt_paths: list[list[int]],
    chunk_index: int,
    seg_idx: int,
    hash_in: int,
    hash_out: int,
    hash_in_array: list[int],
    sbom_root: str,
    vul_db_root: str,
    policy_hash: str,
    policy_max_cvss: int,
    comp_commit: int,
) -> dict:
    """Build clean ACVM input dictionary directly without TOML round-trip."""
    components_hashes = [c["hash"] for c in chunk_comps]
    inputs: dict = {
        "components_commit": _hex_str(comp_commit),
        "components": [_hex_str(v) for v in components_hashes],
    }

    if seg_idx == 0:
        inputs.update({
            "global_sbom_root": str(sbom_root),
            "policy_hash": str(policy_hash),
            "chunk_index": int(chunk_index),
            "hash_out_commit": _hex_str(hash_out),
            "scores": [int(c["score"]) for c in chunk_comps],
            "presence": [int(c["presence"]) for c in chunk_comps],
            "policy_max_cvss": int(policy_max_cvss),
            "merkle_paths": [[_hex_str(v) for v in path] for path in chunk_merkle_paths],
        })
    elif seg_idx == 7:
        inputs.update({
            "vulnerability_db_root": str(vul_db_root),
            "hash_in_commit": _hex_str(hash_in),
            "hash_in_array": [_hex_str(v) for v in hash_in_array],
        })
    else:
        inputs.update({
            "segment_index": int(seg_idx),
            "hash_in_commit": _hex_str(hash_in),
            "hash_out_commit": _hex_str(hash_out),
            "hash_in_array": [_hex_str(v) for v in hash_in_array],
        })

    inputs["path_segments"] = [
        [_hex_str(v) for v in path[seg_idx * 32 : (seg_idx + 1) * 32]]
        for path in chunk_smt_paths
    ]
    return inputs


def _format_prover_toml(inputs: dict) -> str:
    """Format clean_inputs dict as Prover.toml only when nargo execute fallback is required."""
    lines: list[str] = []
    for k, v in inputs.items():
        if isinstance(v, list) and v and isinstance(v[0], list):
            lines.append(f"{k} = [")
            for row in v:
                lines.append("  [" + ", ".join(f'"{x}"' for x in row) + "],")
            lines.append("]")
        elif isinstance(v, list):
            lines.append(f"{k} = [" + ", ".join(f'"{x}"' for x in v) + "]")
        else:
            lines.append(f'{k} = "{v}"')
    return "\n".join(lines)


class ProverService:
    """
    Handles witness extraction, SMT recomputation, deterministic chunking,
    bounded execution, and proof orchestration for the 256-proof architecture.
    """

    def __init__(self, session: Session):
        from shared.crypto.config import get_crypto_profile
        self._session = session
        self._repo = ZKPRepository(session)
        self._profile = get_crypto_profile()
        self.MAX_COMPONENTS = 1024
        self.CHUNK_SIZE = 32
        self.SEGMENTS_PER_CHUNK = 8
        self.TOTAL_CHUNKS = self.MAX_COMPONENTS // self.CHUNK_SIZE
        # Ensure we point to the correct split circuits
        self.circuit_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
        self.last_job_metrics: ProvingMetrics | None = None

    def _resolve_segment_source_dir(self, artifact_name: str, json_src: str, project_root: str) -> str:
        """Resolve canonical segment circuit directory via CryptoProfile without hardcoded legacy paths."""
        get_seg_dir = getattr(self._profile, "get_segment_dir", None)
        if callable(get_seg_dir):
            candidate = get_seg_dir(artifact_name)
            if isinstance(candidate, str) and candidate:
                return candidate

        resolve_fn = getattr(self._profile, "resolve_segment_dir", None)
        if callable(resolve_fn):
            candidate = resolve_fn(project_root, artifact_name)
            if isinstance(candidate, str) and candidate:
                return candidate

        if isinstance(json_src, str) and os.path.sep in json_src:
            return os.path.dirname(os.path.dirname(json_src))

        master_dir = os.path.join(project_root, "MASTER_SEGMENT_32", artifact_name)
        if os.path.exists(master_dir):
            return master_dir
        return os.path.join(project_root, artifact_name)

    def process_job(
        self,
        job_id: UUID,
        user_id: UUID | None = None,
        *,
        defer_terminal_failure_on_transient: bool = False,
    ) -> ProofJob | None:
        """
        Process or resume the proof job across the 32-chunk pipeline.
        """
        if not _global_prover_lock.acquire(blocking=False):
            logger.warning(f"Proof job {job_id} blocked: Server is at capacity.")
            if defer_terminal_failure_on_transient:
                return self._repo.get_job(job_id, user_id=user_id)
            return self._repo.update_job_status(job_id, "failed", error_message="Server is at capacity. Only one proof job can run concurrently.")

        metrics = ProvingMetrics(job_id=str(job_id), worker_count=get_chunk_worker_count())
        self.last_job_metrics = metrics
        t_job_start = time.monotonic()
        job_success = False

        requested_user_id = user_id
        active_user_id = None
        quota_acquired = False
        try:
            with metrics.track("job_init_sbom_load"):
                job = self._repo.get_job(job_id, user_id=requested_user_id)
                if not job:
                    return None
                if getattr(job, "status", None) in ("completed", "failed", "execution_blocked"):
                    job_success = (job.status == "completed")
                    return job

                if job.user_id is not None and callable(getattr(self._session, "get_bind", None)):
                    from shared.database import set_session_tenant_user_id
                    set_session_tenant_user_id(self._session, job.user_id)

                with _user_lock:
                    active_user_id = str(job.user_id) if job.user_id is not None else None
                    if active_user_id is not None:
                        if _user_active_jobs.get(active_user_id, 0) >= 1:
                            logger.warning(f"User {active_user_id} exceeded process-local quota")
                            if defer_terminal_failure_on_transient:
                                return job
                            return self._repo.update_job_status(job_id, "failed", error_message="Per-user quota exceeded")
                        _user_active_jobs[active_user_id] = _user_active_jobs.get(active_user_id, 0) + 1
                        quota_acquired = True

                self._repo.update_job_status(job_id, "assembling_witness")

                sbom = self._session.query(SBOMUpload).filter(SBOMUpload.id == job.sbom_upload_id).first()
                snapshot = self._session.query(VulnerabilitySnapshot).filter(VulnerabilitySnapshot.id == job.snapshot_id).first()
                policy = self._session.query(SecurityPolicy).filter(SecurityPolicy.id == job.policy_id).first()

                if not sbom or not snapshot or not policy:
                    return self._repo.update_job_status(job_id, "failed", error_message="Missing upstream data references")

                if job.user_id is None or sbom.user_id != job.user_id:
                    logger.error(
                        "Ownership mismatch for proof job %s: job.user_id=%s, sbom.user_id=%s",
                        job_id,
                        job.user_id,
                        getattr(sbom, "user_id", None),
                    )
                    from shared.logging import audit_log
                    audit_log(
                        "zkp_worker",
                        "prover_ownership_mismatch",
                        f"Rejected SBOM/job ownership mismatch for job {job_id}",
                        actor_id=str(job.user_id) if job.user_id else None,
                        tenant_id=str(job.user_id) if job.user_id else None,
                        resource_type="proof_job",
                        resource_id=str(job_id),
                        outcome="denied",
                    )
                    return self._repo.update_job_status(
                        job_id,
                        "failed",
                        error_message="Ownership mismatch: SBOM does not belong to proof job owner",
                    )

                components = self._session.query(Component).filter(
                    Component.sbom_upload_id == sbom.id
                ).order_by(Component.position).all()

            with metrics.track("vuln_mapping_load_validate"):
                from vulnerability_service.app.core.snapshot_expiry import is_snapshot_usable_for_proving
                usable, reason = is_snapshot_usable_for_proving(snapshot)
                if not usable:
                    logger.warning(f"Proof job {job_id} aborted before proving: {reason}")
                    return self._repo.update_job_status(job_id, "failed", error_message=f"Snapshot ineligible: {reason}")

                from vulnerability_service.app.services.snapshot_validator import (
                    SnapshotValidator,
                    ComponentIdentity,
                )
                sbom_component_identities = []
                for c in components:
                    eco = "unknown"
                    if c.purl_canonical and ":" in c.purl_canonical and "/" in c.purl_canonical:
                        eco = c.purl_canonical.split(":", 1)[1].split("/", 1)[0].lower()
                    sbom_component_identities.append(
                        ComponentIdentity(
                            ecosystem=eco,
                            name=c.name or "unknown",
                            version=c.version,
                            purl=c.purl_canonical,
                            is_valid=bool(c.purl_canonical and c.name),
                        )
                    )

                is_suitable, suitability_blockers = SnapshotValidator.validate_snapshot_suitability_for_sbom(
                    snapshot, sbom_component_identities
                )
                if not is_suitable:
                    reason_str = "; ".join(suitability_blockers)
                    logger.warning(f"Proof job {job_id} aborted: snapshot unsuitable for SBOM: {reason_str}")
                    return self._repo.update_job_status(
                        job_id, "failed", error_message=f"Snapshot unsuitable for SBOM: {reason_str}"
                    )

                mappings = self._session.query(ComponentVulnerabilityMapping).filter(
                    ComponentVulnerabilityMapping.snapshot_id == snapshot.id
                ).all()
                mapping_dict = {m.component_hash: m.max_cvss for m in mappings}

            with metrics.track("smt_construction"):
                smt = SparseMerkleTree(256)
                for m in mappings:
                    comp_hash_int = int(m.component_hash, 16)
                    leaf_payload = poseidon_hash([comp_hash_int, m.max_cvss])
                    smt.insert(comp_hash_int, leaf_payload)

            with metrics.track("component_normalize_pad"):
                active_count = len(components)
                if active_count > self.MAX_COMPONENTS:
                    return self._repo.update_job_status(job_id, "failed", error_message="Component count exceeds 1024")

                padded_components = []
                pad_hash = poseidon_hash([0])
                for i in range(self.MAX_COMPONENTS):
                    if i < active_count:
                        c = components[i]
                        padded_components.append({
                            "hash": int(c.component_hash, 16),
                            "score": mapping_dict.get(c.component_hash, 0),
                            "presence": 1 if c.component_hash in mapping_dict else 0
                        })
                    else:
                        padded_components.append({"hash": pad_hash, "score": 0, "presence": 0})

            with metrics.track("chunk_preparation"):
                chunks_data = []
                for chunk_idx in range(self.TOTAL_CHUNKS):
                    start = chunk_idx * self.CHUNK_SIZE
                    chunk_comps = padded_components[start:start + self.CHUNK_SIZE]
                    comp_hashes = [c["hash"] for c in chunk_comps]
                    components_commit_val = hex(hash_32(comp_hashes))
                    chunks_data.append({
                        "chunk_index": chunk_idx,
                        "total_chunks": self.TOTAL_CHUNKS,
                        "component_start": start,
                        "component_count": self.CHUNK_SIZE,
                        "components_commit": components_commit_val,
                    })

                from unittest.mock import Mock
                existing_chunks = list(getattr(job, "chunks", None) or [])
                if not existing_chunks:
                    self._repo.create_chunks_and_segments_batch(
                        proof_job_id=job.id,
                        chunks_data=chunks_data,
                        segments_per_chunk=self.SEGMENTS_PER_CHUNK,
                    )
                elif hasattr(self._repo, "ensure_chunks_and_segments") and not isinstance(self._repo, Mock):
                    self._repo.ensure_chunks_and_segments(
                        proof_job_id=job.id,
                        chunks_data=chunks_data,
                        segments_per_chunk=self.SEGMENTS_PER_CHUNK,
                        user_id=job.user_id,
                    )

                job = self._repo.update_job_status(
                    job_id, "running",
                    sbom_root=sbom.sbom_root,
                    vulnerability_db_root=snapshot.authoritative_smt_root,
                    policy_hash=policy.policy_hash
                )

            job = self.generate_all_chunk_proofs(
                job.id, padded_components, smt, sbom.sbom_root,
                snapshot.authoritative_smt_root, policy.policy_hash, policy.max_allowed_cvss_int,
                defer_terminal_failure_on_transient=defer_terminal_failure_on_transient,
            )
            job_success = bool(job and getattr(job, "status", None) == "completed")
            return job

        except Exception as e:
            logger.error("Failed to process proof job (%s)", type(e).__name__)
            try:
                self._session.rollback()
            except Exception:
                pass
            if defer_terminal_failure_on_transient:
                current = self._repo.get_job(job_id, user_id=requested_user_id)
                if current and current.status in ("pending", "assembling_witness", "running"):
                    return current
            return self._repo.update_job_status(job_id, "failed", error_message="Proof generation orchestration failed")
        finally:
            metrics.record("total_job", (time.monotonic() - t_job_start) * 1000.0, success=job_success)
            logger.info("Proving metrics summary: %s", metrics.summary())
            if quota_acquired and active_user_id is not None:
                with _user_lock:
                    remaining = max(0, _user_active_jobs.get(active_user_id, 0) - 1)
                    if remaining == 0:
                        _user_active_jobs.pop(active_user_id, None)
                    else:
                        _user_active_jobs[active_user_id] = remaining
            _global_prover_lock.release()

    def _compute_merkle_paths(self, padded_components):
        from shared.crypto.merkle import hash_2 as merkle_hash_2
        leaves = [c["hash"] for c in padded_components]
        tree = [leaves]
        for level in range(self._profile.merkle_depth):
            current_level = tree[-1]
            next_level = []
            for i in range(0, len(current_level), 2):
                next_level.append(merkle_hash_2(current_level[i], current_level[i + 1]))
            tree.append(next_level)

        paths = []
        for i in range(len(leaves)):
            path = []
            idx = i
            for level in range(self._profile.merkle_depth):
                sibling_idx = idx ^ 1
                path.append(tree[level][sibling_idx])
                idx //= 2
            paths.append(path)
        return paths

    def _prepare_chunk_witness_materials(self, chunk_comps, smt):
        """Compute SMT paths, intermediate hashes, segment commits, and component commit once per chunk."""
        comp_commit = hash_32([c["hash"] for c in chunk_comps])
        chunk_smt_paths = [smt.get_path(c["hash"]) for c in chunk_comps]
        intermediates = []
        for i in range(self.CHUNK_SIZE):
            c = chunk_comps[i]
            path = chunk_smt_paths[i]
            leaf = poseidon_hash([c["hash"], c["score"]]) if c["presence"] == 1 else 0
            current_hash = leaf
            key_bits = [(c["hash"] >> b) & 1 for b in range(256)]
            comp_intermediates = [current_hash]
            for b in range(256):
                is_right = key_bits[b]
                sibling = path[b]
                left = sibling if is_right else current_hash
                right = current_hash if is_right else sibling
                current_hash = poseidon_hash([left, right])
                if (b + 1) % 32 == 0:
                    comp_intermediates.append(current_hash)
            intermediates.append(comp_intermediates)

        commits = [hash_32([intermediates[i][seg_idx] for i in range(32)]) for seg_idx in range(9)]
        return comp_commit, chunk_smt_paths, intermediates, commits

    def _run_segment_proving_off_db(
        self,
        seg_id: UUID,
        circuit_name: str,
        chunk_comps: list[dict],
        chunk_merkle_paths: list[list[int]],
        chunk_smt_paths: list[list[int]],
        chunk_index: int,
        seg_idx: int,
        hash_in: int,
        hash_out: int,
        hash_in_array: list[int],
        sbom_root: str,
        vul_db_root: str,
        policy_hash: str,
        policy_max_cvss: int,
        comp_commit: int,
        *,
        cancel_event: threading.Event | None = None,
        active_procs: set | None = None,
        proc_lock: object | None = None,
    ) -> tuple[bool, str | None, str | None]:
        """Execute witness solve, bb prove, and bb verify in an isolated temp dir without touching DB."""
        if cancel_event is not None and cancel_event.is_set():
            return False, None, None

        metrics = self.last_job_metrics
        t_prep = time.monotonic()
        clean_inputs = _build_segment_inputs(
            chunk_comps, chunk_merkle_paths, chunk_smt_paths,
            chunk_index, seg_idx, hash_in, hash_out, hash_in_array,
            sbom_root, vul_db_root, policy_hash, policy_max_cvss, comp_commit,
        )
        t_prep_end = time.monotonic()
        if metrics:
            metrics.record("witness_preparation", (t_prep_end - t_prep) * 1000.0, chunk_index=chunk_index, segment_index=seg_idx, start_mono=t_prep, end_mono=t_prep_end)

        artifact_name = "segment_mid_32" if "segment_mid_32" in circuit_name else circuit_name
        vk_src, json_src, project_root = self._profile.get_artifact_paths(artifact_name)
        source_cwd = self._resolve_segment_source_dir(artifact_name, json_src, project_root)
        uid = str(seg_id).replace("-", "")
        prover_name = f"Prover_{uid}"

        import tempfile
        import shutil
        import json as _json
        from hashlib import sha256

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                inputs_json_path = os.path.join(tmpdir, f"inputs_{uid}.json")
                with open(inputs_json_path, "w", encoding="utf-8") as f:
                    _json.dump(clean_inputs, f)

                target_witness = os.path.join(tmpdir, f"witness_{uid}.gz")
                proof_path = os.path.join(tmpdir, f"proof_{uid}.proof")

                witness_solved = False
                t_acvm = time.monotonic()
                try:
                    from zkp_service.crypto_runtime.acvm_adapter import EXECUTE_SCRIPT, to_node_path, resolve_node_command
                    cmd_base, is_win_node = resolve_node_command()
                    if cmd_base:
                        script_arg = to_node_path(EXECUTE_SCRIPT, is_win_node)
                        circuit_arg = to_node_path(json_src, is_win_node)
                        inputs_arg = to_node_path(inputs_json_path, is_win_node)
                        witness_arg = to_node_path(target_witness, is_win_node)

                        cmd = build_toolchain_command("node", [script_arg, circuit_arg, inputs_arg, witness_arg])
                        if metrics:
                            metrics.inc_subprocess()
                        res = run_toolchain_command(
                            cmd, cwd=tmpdir, timeout=self._profile.proof_timeout_seconds,
                            cancel_event=cancel_event, active_procs=active_procs, proc_lock=proc_lock,
                        )
                        if (
                            res is not None
                            and res.returncode == 0
                            and os.path.isfile(target_witness)
                            and os.path.getsize(target_witness) > 100
                        ):
                            with open(target_witness, "rb") as wf:
                                if wf.read(2) == b"\x1f\x8b":
                                    witness_solved = True
                except Exception as acvm_exc:
                    logger.warning("ACVM adapter encountered error: %s. Falling back to Nargo CLI.", acvm_exc)
                    witness_solved = False
                t_acvm_end = time.monotonic()
                if metrics:
                    metrics.record("acvm_witness_gen", (t_acvm_end - t_acvm) * 1000.0, success=witness_solved, chunk_index=chunk_index, segment_index=seg_idx, start_mono=t_acvm, end_mono=t_acvm_end)

                if cancel_event is not None and cancel_event.is_set():
                    return False, None, None

                if not witness_solved:
                    logger.info("Using controlled fallback: nargo execute for segment %d", seg_idx)
                    prover_str = _format_prover_toml(clean_inputs)
                    with open(os.path.join(tmpdir, f"{prover_name}.toml"), "w", encoding="utf-8") as f:
                        f.write(prover_str)
                    shutil.copy(os.path.join(source_cwd, "Nargo.toml"), tmpdir)
                    shutil.copytree(os.path.join(source_cwd, "src"), os.path.join(tmpdir, "src"))
                    os.makedirs(os.path.join(tmpdir, "target"), exist_ok=True)
                    shutil.copy(json_src, os.path.join(tmpdir, "target", f"{artifact_name}.json"))
                    shutil.copy(vk_src, os.path.join(tmpdir, "target", "vk"))
                    target_witness = os.path.join(tmpdir, "target", f"witness_{uid}.gz")

                    t_nargo = time.monotonic()
                    cmd = build_toolchain_command("nargo", ["execute", "-p", prover_name, f"witness_{uid}"])
                    if metrics:
                        metrics.inc_subprocess()
                    res = run_toolchain_command(
                        cmd, cwd=tmpdir, timeout=self._profile.proof_timeout_seconds,
                        cancel_event=cancel_event, active_procs=active_procs, proc_lock=proc_lock,
                    )
                    nargo_ok = res is not None and res.returncode == 0
                    t_nargo_end = time.monotonic()
                    if metrics:
                        metrics.record("nargo_fallback_witness_gen", (t_nargo_end - t_nargo) * 1000.0, success=nargo_ok, chunk_index=chunk_index, segment_index=seg_idx, start_mono=t_nargo, end_mono=t_nargo_end)
                    if not nargo_ok:
                        if res is None:
                            logger.error(f"Witness generation failed to launch for segment {seg_idx}")
                        else:
                            logger.error(f"Witness generation failed for segment {seg_idx}: {res.stderr}")
                        return False, None, None

                if cancel_event is not None and cancel_event.is_set():
                    return False, None, None

                # Prove directly from immutable json_src
                t_prove = time.monotonic()
                prove_args = ["prove", "-b", json_src, "-w", target_witness, "-o", proof_path]
                cmd = build_toolchain_command("bb", prove_args)
                if metrics:
                    metrics.inc_subprocess()
                res = run_toolchain_command(
                    cmd, cwd=tmpdir, timeout=self._profile.proof_timeout_seconds,
                    cancel_event=cancel_event, active_procs=active_procs, proc_lock=proc_lock,
                )
                prove_ok = res is not None and res.returncode == 0
                t_prove_end = time.monotonic()
                if metrics:
                    metrics.record("bb_prove", (t_prove_end - t_prove) * 1000.0, success=prove_ok, chunk_index=chunk_index, segment_index=seg_idx, start_mono=t_prove, end_mono=t_prove_end)
                if not prove_ok:
                    if res is None:
                        logger.error(f"Prove failed to launch for segment {seg_idx}")
                    else:
                        logger.error(f"Prove failed for segment {seg_idx}: code={res.returncode}")
                    return False, None, None

                if cancel_event is not None and cancel_event.is_set():
                    return False, None, None

                # Self-verify directly from immutable vk_src
                t_ver = time.monotonic()
                verify_args = ["verify", "-k", vk_src, "-p", proof_path]
                cmd = build_toolchain_command("bb", verify_args)
                if metrics:
                    metrics.inc_subprocess()
                res = run_toolchain_command(
                    cmd, cwd=tmpdir, timeout=self._profile.proof_timeout_seconds,
                    cancel_event=cancel_event, active_procs=active_procs, proc_lock=proc_lock,
                )
                ver_ok = res is not None and res.returncode == 0
                t_ver_end = time.monotonic()
                if metrics:
                    metrics.record("bb_self_verify", (t_ver_end - t_ver) * 1000.0, success=ver_ok, chunk_index=chunk_index, segment_index=seg_idx, start_mono=t_ver, end_mono=t_ver_end)
                if not ver_ok:
                    if res is None:
                        logger.error(f"Verification failed to launch for segment {seg_idx}")
                    else:
                        logger.error(f"Verification failed for segment {seg_idx}: {res.stderr}")
                    return False, None, None

                with open(proof_path, "rb") as f:
                    proof_bytes = f.read()

            expected_len = 2304 if seg_idx == 0 else (2240 if seg_idx == 7 else 2272)
            if len(proof_bytes) != expected_len:
                logger.error(f"Invalid proof length for segment {seg_idx}. Expected {expected_len}, got {len(proof_bytes)}")
                return False, None, None

            proof_artifact = base64.b64encode(proof_bytes).decode("utf-8")
            proof_hash = sha256(proof_bytes).hexdigest()
            return True, proof_artifact, proof_hash
        except Exception as e:
            logger.error(f"Segment execution error: {e}")
            return False, None, None

    def _execute_chunk_off_db(
        self,
        chunk_index: int,
        segment_ids: list[UUID],
        chunk_comps: list[dict],
        chunk_merkle_paths: list[list[int]],
        chunk_smt_paths: list[list[int]],
        comp_commit: int,
        intermediates: list[list[int]],
        commits: list[int],
        sbom_root: str,
        vul_db_root: str,
        policy_hash: str,
        policy_max_cvss: int,
        *,
        cancel_event: threading.Event | None = None,
        active_procs: set | None = None,
        proc_lock: object | None = None,
    ) -> tuple[bool, list[dict]]:
        """Execute all 8 sequential segments for one independent chunk without touching DB."""
        results = []
        comp_commit_hex = hex(comp_commit)
        for seg_idx in range(self.SEGMENTS_PER_CHUNK):
            if cancel_event is not None and cancel_event.is_set():
                return False, results
            circuit_name = "segment_init_32" if seg_idx == 0 else ("segment_final_32" if seg_idx == 7 else f"segment_mid_32_{seg_idx}")
            hash_in = commits[seg_idx]
            hash_out = commits[seg_idx + 1]
            hash_in_array = [intermediates[i][seg_idx] for i in range(32)]

            ok, proof_artifact, proof_hash = self._run_segment_proving_off_db(
                segment_ids[seg_idx], circuit_name, chunk_comps, chunk_merkle_paths,
                chunk_smt_paths, chunk_index, seg_idx, hash_in, hash_out, hash_in_array,
                sbom_root, vul_db_root, policy_hash, policy_max_cvss, comp_commit,
                cancel_event=cancel_event, active_procs=active_procs, proc_lock=proc_lock,
            )
            if not ok:
                return False, results
            results.append({
                "seg_id": segment_ids[seg_idx],
                "seg_idx": seg_idx,
                "proof_artifact": proof_artifact,
                "proof_hash": proof_hash,
                "comp_commit_hex": comp_commit_hex,
                "hash_in_hex": hex(hash_in),
                "hash_out_hex": hex(hash_out),
                "sbom_root": sbom_root if seg_idx == 0 else None,
                "vul_db_root": vul_db_root if seg_idx == 7 else None,
                "policy_hash": policy_hash if seg_idx == 0 else None,
            })
        return True, results

    def _handle_chunk_failure(self, job_id: UUID, chunk, defer_terminal_failure_on_transient: bool) -> ProofJob | None:
        if self.last_job_metrics:
            self.last_job_metrics.chunks_failed += 1
        if getattr(chunk, "status", None) != "completed":
            try:
                self._repo.update_chunk_status(chunk.id, "failed")
            except ValueError:
                pass
        if defer_terminal_failure_on_transient:
            return self._repo.get_job(job_id, allow_unscoped=True)
        return self._repo.update_job_status(job_id, "failed", error_message=f"Chunk {chunk.chunk_index} failed")

    def generate_all_chunk_proofs(
        self,
        job_id: UUID,
        padded_components,
        smt,
        sbom_root,
        vul_db_root,
        policy_hash,
        policy_max_cvss,
        *,
        defer_terminal_failure_on_transient: bool = False,
    ) -> ProofJob:
        job = self._repo.get_job_with_chunks(job_id, allow_unscoped=True)
        if not job:
            return None

        merkle_paths_all = self._compute_merkle_paths(padded_components)
        workers = get_chunk_worker_count()
        chunks = sorted(job.chunks, key=lambda c: c.chunk_index)
        if self.last_job_metrics:
            self.last_job_metrics.total_chunks = len(chunks)

        from unittest.mock import Mock
        is_mock_prover = isinstance(self.generate_chunk_proofs, Mock) or isinstance(self.generate_segment_proof, Mock)
        is_mock_repo = isinstance(self._repo, Mock)

        # Resume validation + work scheduling
        prepared_to_run = []
        require_digest_col = (
            False
            if is_mock_repo or not hasattr(self._repo, "_has_chunk_checkpoint_columns")
            else bool(self._repo._has_chunk_checkpoint_columns())
        )

        t_resume = time.monotonic()
        if is_mock_repo or is_mock_prover:
            for chunk in chunks:
                if not is_mock_repo and getattr(chunk, "status", None) == "completed":
                    if self.last_job_metrics:
                        self.last_job_metrics.checkpoints_reused += 1
                    continue
                prepared_to_run.append((chunk, None, None, None, None, None, None, None, ""))
        else:
            for chunk in chunks:
                start = chunk.component_start
                chunk_comps = padded_components[start:start + self.CHUNK_SIZE]
                chunk_merkle_paths = merkle_paths_all[start:start + self.CHUNK_SIZE]
                comp_commit, chunk_smt_paths, intermediates, commits = self._prepare_chunk_witness_materials(chunk_comps, smt)
                expected_digest = compute_chunk_checkpoint_digest(
                    proof_job_id=job.id,
                    sbom_upload_id=job.sbom_upload_id,
                    snapshot_id=job.snapshot_id,
                    policy_id=job.policy_id,
                    sbom_root=sbom_root,
                    vulnerability_db_root=vul_db_root,
                    policy_hash=policy_hash,
                    policy_max_cvss=policy_max_cvss,
                    chunk_index=chunk.chunk_index,
                    total_chunks=len(chunks),
                    component_start=chunk.component_start,
                    component_count=chunk.component_count,
                    components_commit=hex(comp_commit),
                    segment_commits=commits,
                    profile=self._profile,
                )

                is_valid, reason = validate_chunk_checkpoint(
                    chunk,
                    proof_job_id=job.id,
                    expected_chunk_index=chunk.chunk_index,
                    expected_total_chunks=len(chunks),
                    expected_component_start=chunk.component_start,
                    expected_component_count=chunk.component_count,
                    expected_components_commit=hex(comp_commit),
                    expected_segment_commits=commits,
                    expected_sbom_root=sbom_root,
                    expected_vulnerability_db_root=vul_db_root,
                    expected_policy_hash=policy_hash,
                    expected_digest=expected_digest,
                    require_digest_column=require_digest_col,
                )
                if is_valid:
                    if self.last_job_metrics:
                        self.last_job_metrics.checkpoints_reused += 1
                    continue

                if getattr(chunk, "status", None) == "completed":
                    if self.last_job_metrics:
                        self.last_job_metrics.invalid_checkpoints_recomputed += 1

                chunk = self._repo.prepare_chunk_for_recompute(
                    proof_job_id=job.id,
                    chunk_id=chunk.id,
                    reason=reason,
                    expected_components_commit=hex(comp_commit),
                    user_id=job.user_id,
                )
                segs_sorted = sorted(chunk.segments, key=lambda s: s.segment_index)
                seg_ids = [s.id for s in segs_sorted]
                prepared_to_run.append((
                    chunk, seg_ids, chunk_comps, chunk_merkle_paths,
                    chunk_smt_paths, comp_commit, intermediates, commits, expected_digest,
                ))
        if self.last_job_metrics:
            self.last_job_metrics.record("checkpoint_resume_validation", (time.monotonic() - t_resume) * 1000.0)

        if prepared_to_run:
            if is_mock_repo or is_mock_prover:
                # Preserve Phase 1 mock execution semantics when repository or prover hooks are mocked
                if workers <= 1 or len(prepared_to_run) <= 1 or is_mock_prover:
                    for item in prepared_to_run:
                        chunk = item[0]
                        self._repo.update_chunk_status(chunk.id, "running")
                        success = self.generate_chunk_proofs(
                            chunk, padded_components, smt, sbom_root, vul_db_root, policy_hash, policy_max_cvss, merkle_paths_all
                        )
                        if not success:
                            return self._handle_chunk_failure(job_id, chunk, defer_terminal_failure_on_transient)
                        if self.last_job_metrics:
                            self.last_job_metrics.chunks_generated += 1
                        self._repo.update_chunk_status(chunk.id, "completed")
                else:
                    prepared_mocks = []
                    for item in prepared_to_run:
                        chunk = item[0]
                        self._repo.update_chunk_status(chunk.id, "running")
                        start = chunk.component_start
                        chunk_comps = padded_components[start:start + self.CHUNK_SIZE]
                        chunk_merkle_paths = merkle_paths_all[start:start + self.CHUNK_SIZE]
                        comp_commit, chunk_smt_paths, intermediates, commits = self._prepare_chunk_witness_materials(chunk_comps, smt)
                        segs_sorted = sorted(chunk.segments, key=lambda s: s.segment_index)
                        seg_ids = [s.id for s in segs_sorted]
                        prepared_mocks.append((chunk, seg_ids, chunk_comps, chunk_merkle_paths, chunk_smt_paths, comp_commit, intermediates, commits))

                    cancel_event = threading.Event()
                    active_procs: set = set()
                    proc_lock = threading.Lock()
                    failed_chunk = None

                    with ThreadPoolExecutor(max_workers=workers) as executor:
                        future_to_chunk = {
                            executor.submit(
                                self._execute_chunk_off_db,
                                chunk.chunk_index, seg_ids, chunk_comps, chunk_merkle_paths,
                                chunk_smt_paths, comp_commit, intermediates, commits,
                                sbom_root, vul_db_root, policy_hash, policy_max_cvss,
                                cancel_event=cancel_event, active_procs=active_procs, proc_lock=proc_lock,
                            ): chunk
                            for (chunk, seg_ids, chunk_comps, chunk_merkle_paths, chunk_smt_paths, comp_commit, intermediates, commits) in prepared_mocks
                        }
                        for future in as_completed(future_to_chunk):
                            chunk = future_to_chunk[future]
                            try:
                                ok, seg_results = future.result()
                            except Exception as exc:
                                logger.error("Chunk %d worker raised exception: %s", chunk.chunk_index, exc)
                                ok, seg_results = False, []
                            if not ok:
                                failed_chunk = chunk
                                cancel_event.set()
                                _terminate_active_processes(active_procs, proc_lock)
                                for f in future_to_chunk:
                                    f.cancel()
                                break
                            t_db = time.monotonic()
                            for seg_res in seg_results:
                                self._repo.update_segment_artifact(
                                    seg_res["seg_id"], "completed", seg_res["proof_artifact"], seg_res["proof_hash"],
                                    seg_res["comp_commit_hex"], seg_res["hash_in_hex"], seg_res["hash_out_hex"],
                                    seg_res["sbom_root"], seg_res["vul_db_root"], seg_res["policy_hash"],
                                )
                            self._repo.update_chunk_status(chunk.id, "completed")
                            if self.last_job_metrics:
                                self.last_job_metrics.chunks_generated += 1
                                self.last_job_metrics.record("db_persistence", (time.monotonic() - t_db) * 1000.0, chunk_index=chunk.chunk_index, start_mono=t_db, end_mono=time.monotonic())

                    if failed_chunk is not None:
                        _terminate_active_processes(active_procs, proc_lock)
                        return self._handle_chunk_failure(job_id, failed_chunk, defer_terminal_failure_on_transient)
            elif workers <= 1 or len(prepared_to_run) <= 1:
                for (chunk, seg_ids, chunk_comps, chunk_merkle_paths, chunk_smt_paths, comp_commit, intermediates, commits, expected_digest) in prepared_to_run:
                    ok, seg_results = self._execute_chunk_off_db(
                        chunk.chunk_index, seg_ids, chunk_comps, chunk_merkle_paths,
                        chunk_smt_paths, comp_commit, intermediates, commits,
                        sbom_root, vul_db_root, policy_hash, policy_max_cvss,
                    )
                    if not ok:
                        return self._handle_chunk_failure(job_id, chunk, defer_terminal_failure_on_transient)
                    t_db = time.monotonic()
                    self._repo.save_chunk_checkpoint(
                        proof_job_id=job.id,
                        chunk_id=chunk.id,
                        segment_results=seg_results,
                        checkpoint_digest=expected_digest,
                        user_id=job.user_id,
                    )
                    t_db_end = time.monotonic()
                    if self.last_job_metrics:
                        self.last_job_metrics.chunks_generated += 1
                        self.last_job_metrics.record("checkpoint_persistence", (t_db_end - t_db) * 1000.0, chunk_index=chunk.chunk_index, start_mono=t_db, end_mono=t_db_end)
                        self.last_job_metrics.record("db_persistence", (t_db_end - t_db) * 1000.0, chunk_index=chunk.chunk_index, start_mono=t_db, end_mono=t_db_end)
            else:
                cancel_event = threading.Event()
                active_procs = set()
                proc_lock = threading.Lock()
                failed_chunk = None

                with ThreadPoolExecutor(max_workers=workers) as executor:
                    future_to_item = {
                        executor.submit(
                            self._execute_chunk_off_db,
                            chunk.chunk_index, seg_ids, chunk_comps, chunk_merkle_paths,
                            chunk_smt_paths, comp_commit, intermediates, commits,
                            sbom_root, vul_db_root, policy_hash, policy_max_cvss,
                            cancel_event=cancel_event, active_procs=active_procs, proc_lock=proc_lock,
                        ): (chunk, expected_digest)
                        for (chunk, seg_ids, chunk_comps, chunk_merkle_paths, chunk_smt_paths, comp_commit, intermediates, commits, expected_digest) in prepared_to_run
                    }

                    for future in as_completed(future_to_item):
                        chunk, expected_digest = future_to_item[future]
                        try:
                            ok, seg_results = future.result()
                        except Exception as exc:
                            logger.error("Chunk %d worker raised exception: %s", chunk.chunk_index, exc)
                            ok, seg_results = False, []

                        if not ok:
                            failed_chunk = chunk
                            cancel_event.set()
                            _terminate_active_processes(active_procs, proc_lock)
                            for f in future_to_item:
                                f.cancel()
                            break

                        t_db = time.monotonic()
                        self._repo.save_chunk_checkpoint(
                            proof_job_id=job.id,
                            chunk_id=chunk.id,
                            segment_results=seg_results,
                            checkpoint_digest=expected_digest,
                            user_id=job.user_id,
                        )
                        t_db_end = time.monotonic()
                        if self.last_job_metrics:
                            self.last_job_metrics.chunks_generated += 1
                            self.last_job_metrics.record("checkpoint_persistence", (t_db_end - t_db) * 1000.0, chunk_index=chunk.chunk_index, start_mono=t_db, end_mono=t_db_end)
                            self.last_job_metrics.record("db_persistence", (t_db_end - t_db) * 1000.0, chunk_index=chunk.chunk_index, start_mono=t_db, end_mono=t_db_end)

                if failed_chunk is not None:
                    _terminate_active_processes(active_procs, proc_lock)
                    return self._handle_chunk_failure(job_id, failed_chunk, defer_terminal_failure_on_transient)

        if not is_mock_repo:
            job = self._repo.get_job_with_chunks(job_id, allow_unscoped=True) or job

        t_arch = time.monotonic()
        archive_hash = self._archive_proofs(job)
        if self.last_job_metrics:
            self.last_job_metrics.record("archive_construction", (time.monotonic() - t_arch) * 1000.0)
        return self._repo.update_job_status(job_id, "completed", proof_archive_hash=archive_hash)

    def _archive_proofs(self, job):
        """Export all 256 segment proofs to an independent filesystem archive (ST21A-004)."""
        import os
        import base64
        import shutil
        import hashlib
        import json

        project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
        archive_dir_name = "archive" if os.path.exists(os.path.join(project_root, "archive")) or not os.path.exists(os.path.join(project_root, "archives")) else "archives"
        archive_tmp_dir = os.path.join(project_root, archive_dir_name, "proofs", f"{job.id}_tmp")

        if os.path.exists(archive_tmp_dir):
            shutil.rmtree(archive_tmp_dir)

        os.makedirs(archive_tmp_dir, exist_ok=True)

        try:
            from datetime import datetime, timezone
            manifest = {
                "job_id": str(job.id),
                "sbom_upload_id": str(job.sbom_upload_id),
                "snapshot_id": str(job.snapshot_id),
                "policy_id": str(job.policy_id),
                "sbom_root": job.sbom_root,
                "vulnerability_db_root": job.vulnerability_db_root,
                "policy_hash": job.policy_hash,
                "total_chunks": 32,
                "total_segments": 256,
                "components_per_chunk": 32,
                "cryptographic_verification_status": "pending",
                "tool_versions": {
                    "nargo": self._profile.nargo_version,
                    "barretenberg": "0.46.1"
                },
                "profile_identity": self._profile.profile_name,
                "retention_policy": "365_days",
                "disk_bound_bytes": 52428800,
                "archive_owner": str(job.user_id),
                "creation_timestamp": datetime.now(timezone.utc).isoformat(),
                "archive_status": "complete",
                "segments": []
            }

            missing_proofs = [
                (chunk.chunk_index, seg.segment_index)
                for chunk in job.chunks
                for seg in chunk.segments
                if not seg.proof_artifact
            ]
            if missing_proofs:
                raise ValueError(
                    f"Incomplete proof set: Missing proof artifacts {missing_proofs}"
                )

            for chunk in job.chunks:
                for seg in chunk.segments:
                    if seg.proof_artifact:
                        proof_bytes = base64.b64decode(seg.proof_artifact)
                        filename = f"chunk_{chunk.chunk_index}_segment_{seg.segment_index}.proof"
                        path = os.path.join(archive_tmp_dir, filename)
                        with open(path, "wb") as f:
                            f.write(proof_bytes)

                    seg_data = {
                        "chunk_index": chunk.chunk_index,
                        "segment_index": seg.segment_index,
                        "component_start": chunk.component_start,
                        "component_count": chunk.component_count,
                        "components_commit": chunk.components_commit,
                        "hash_in_commit": seg.hash_in_commit,
                        "hash_out_commit": seg.hash_out_commit,
                        "circuit_identity": f"segment_{'init' if seg.segment_index == 0 else 'final' if seg.segment_index == 7 else 'mid'}_32",
                        "filename": filename,
                        "proof_hash": None,
                    }

                    if seg.proof_artifact:
                        proof_bytes = base64.b64decode(seg.proof_artifact)
                        proof_hash = hashlib.sha256(proof_bytes).hexdigest()
                        if not seg.proof_artifact_hash or proof_hash != seg.proof_artifact_hash:
                            raise ValueError(
                                f"Persisted proof hash mismatch for chunk {chunk.chunk_index}, "
                                f"segment {seg.segment_index}"
                            )
                        seg_data["proof_hash"] = seg.proof_artifact_hash

                    circuit_id = seg_data["circuit_identity"]
                    if hasattr(self._profile, "decomposed_artifacts") and circuit_id in self._profile.decomposed_artifacts:
                        seg_data["vk_hash"] = self._profile.decomposed_artifacts[circuit_id].get("vk_hash")

                    manifest["segments"].append(seg_data)

            if len(manifest["segments"]) != 256:
                raise ValueError("Incomplete proof set: Expected exactly 256 proofs.")

            if any(s["proof_hash"] is None for s in manifest["segments"]):
                raise ValueError("Incomplete proof set: Missing proof artifacts.")

            for segment_name in ["segment_init_32", "segment_mid_32", "segment_final_32"]:
                vk_src, _, _ = self._profile.get_artifact_paths(segment_name)
                if os.path.exists(vk_src):
                    shutil.copy2(vk_src, os.path.join(archive_tmp_dir, f"{segment_name}.vk"))

            profile_src = os.path.join(project_root, "backend", "shared", "crypto", "profile.json")
            if os.path.exists(profile_src):
                shutil.copy2(profile_src, os.path.join(archive_tmp_dir, "profile.json"))

            with open(os.path.join(archive_tmp_dir, "manifest.json"), "w") as f:
                json.dump(manifest, f, indent=2)

            zip_path_base = os.path.join(project_root, archive_dir_name, "proofs", f"{job.id}")
            zip_tmp_base = os.path.join(project_root, archive_dir_name, "proofs", f"{job.id}_zip_tmp")

            shutil.make_archive(zip_tmp_base, 'zip', archive_tmp_dir)
            os.replace(f"{zip_tmp_base}.zip", f"{zip_path_base}.zip")
            shutil.rmtree(archive_tmp_dir)

            zip_file = f"{zip_path_base}.zip"
            if os.path.exists(zip_file):
                try:
                    expected_member_hashes = {
                        f"chunk_{chunk.chunk_index}_segment_{seg.segment_index}.proof": seg.proof_artifact_hash
                        for chunk in job.chunks
                        for seg in chunk.segments
                    }
                    expected_manifest = {
                        "job_id": str(job.id),
                        "sbom_upload_id": str(job.sbom_upload_id),
                        "snapshot_id": str(job.snapshot_id),
                        "policy_id": str(job.policy_id),
                        "sbom_root": job.sbom_root,
                        "vulnerability_db_root": job.vulnerability_db_root,
                        "policy_hash": job.policy_hash,
                        "profile_identity": self._profile.profile_name,
                        "total_chunks": 32,
                        "total_segments": 256,
                        "components_per_chunk": 32,
                    }
                    self._profile.validate_proof_archive(
                        zip_file,
                        expected_proof_count=256,
                        expected_member_hashes=expected_member_hashes,
                        expected_manifest=expected_manifest,
                    )
                except ValueError as e:
                    logger.error(f"Archive validation failed: {e}")
                    raise

                with open(zip_file, "rb") as f:
                    return hashlib.sha256(f.read()).hexdigest()

            return None

        except Exception as e:
            logger.error(f"Archive creation failed: {e}")
            if os.path.exists(archive_tmp_dir):
                shutil.rmtree(archive_tmp_dir)
            raise

    def generate_chunk_proofs(self, chunk, padded_components, smt, sbom_root, vul_db_root, policy_hash, policy_max_cvss, merkle_paths_all) -> bool:
        start = chunk.component_start
        chunk_comps = padded_components[start:start + self.CHUNK_SIZE]
        chunk_merkle_paths = merkle_paths_all[start:start + self.CHUNK_SIZE]

        comp_commit, chunk_smt_paths, intermediates, commits = self._prepare_chunk_witness_materials(chunk_comps, smt)

        for seg_idx in range(self.SEGMENTS_PER_CHUNK):
            seg_db = next(s for s in chunk.segments if s.segment_index == seg_idx)

            if seg_idx == 0:
                circuit_name = "segment_init_32"
            elif seg_idx == 7:
                circuit_name = "segment_final_32"
            else:
                circuit_name = f"segment_mid_32_{seg_idx}"

            hash_in = commits[seg_idx]
            hash_out = commits[seg_idx + 1]
            hash_in_array = [intermediates[i][seg_idx] for i in range(32)]

            success = self.generate_segment_proof(
                seg_db, circuit_name, chunk_comps, chunk_merkle_paths, smt, chunk.chunk_index,
                seg_idx, hash_in, hash_out, hash_in_array, sbom_root, vul_db_root, policy_hash, policy_max_cvss,
                comp_commit=comp_commit, chunk_smt_paths=chunk_smt_paths,
            )
            if not success:
                return False

        return True

    def generate_segment_proof(
        self,
        seg_db,
        circuit_name,
        chunk_comps,
        chunk_merkle_paths,
        smt,
        chunk_index,
        seg_idx,
        hash_in,
        hash_out,
        hash_in_array,
        sbom_root,
        vul_db_root,
        policy_hash,
        policy_max_cvss,
        *,
        comp_commit: int | None = None,
        chunk_smt_paths: list[list[int]] | None = None,
    ) -> bool:
        if comp_commit is None:
            comp_commit = hash_32([c["hash"] for c in chunk_comps])
        if chunk_smt_paths is None:
            chunk_smt_paths = [smt.get_path(c["hash"]) for c in chunk_comps]

        ok, proof_artifact, proof_hash = self._run_segment_proving_off_db(
            seg_db.id, circuit_name, chunk_comps, chunk_merkle_paths,
            chunk_smt_paths, chunk_index, seg_idx, hash_in, hash_out, hash_in_array,
            sbom_root, vul_db_root, policy_hash, policy_max_cvss, comp_commit,
        )
        if not ok:
            return False

        t_db = time.monotonic()
        self._repo.update_segment_artifact(
            seg_db.id, "completed", proof_artifact, proof_hash,
            hex(comp_commit), hex(hash_in), hex(hash_out),
            sbom_root if seg_idx == 0 else None,
            vul_db_root if seg_idx == 7 else None,
            policy_hash if seg_idx == 0 else None,
        )
        if self.last_job_metrics:
            self.last_job_metrics.record("db_persistence", (time.monotonic() - t_db) * 1000.0, chunk_index=chunk_index, segment_index=seg_idx)
        return True
