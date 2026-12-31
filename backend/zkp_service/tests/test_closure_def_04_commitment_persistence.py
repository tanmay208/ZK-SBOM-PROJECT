"""
CLOSURE-DEF-04 Regression Suite:
  - Authoritative V2 commitment resolution & atomic persistence on zkp.proof_jobs
  - Malformed, missing, unfrozen, inactive, tenant-mismatch fail-closed rejection
  - Proof-generation & commit-failure rollback (never leaves misleading completed state)
  - Terminal-state idempotency guard & retry safety
  - prover_toml global_sbom_root mismatch rejection
  - NoirVerifier V2 dispatch negative checks (missing/mismatched commitments, mixed V1/V2, path traversal)
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from policy_service.app.models.policy_models import SecurityPolicy
from sbom_service.app.models.sbom_models import SBOMUpload
from shared.crypto.version_dispatch import CrossVersionError, VersionDispatchError, resolve_circuit_spec
from shared.database import Base
from verification_service.app.core.verifier import (
    PUBLIC_INPUT_MISMATCH,
    STRUCTURAL_REJECTION,
    NoirVerifier,
)
from vulnerability_service.app.models.vulnerability_models import VulnerabilitySnapshot
from zkp_service.app.models.zkp_models import ChunkProofSet, ProofJob
from zkp_service.app.services.v2_prover_service import V2ProofResult, V2ProverService

SBOM_ROOT = "0x" + "1" * 64
VULN_ROOT = "0x" + "2" * 64
POL_HASH = "0x" + "3" * 64
OTHER_ROOT = "0x" + "9" * 64


def _make_sqlite_session_factory():
    engine = create_engine("sqlite:///:memory:")
    for tbl in Base.metadata.tables.values():
        tbl.schema = None
    for cls in (SBOMUpload, VulnerabilitySnapshot, SecurityPolicy, ProofJob, ChunkProofSet):
        cls.__table__.create(bind=engine, checkfirst=True)
    return sessionmaker(bind=engine)


def _seed_valid_records(s, *, uid=None, sbom_root=SBOM_ROOT, vuln_root=VULN_ROOT, pol_hash=POL_HASH, snap_status="frozen", pol_active=1, sbom_uid=None, job_status="pending"):
    uid = uid or uuid.uuid4()
    sbom_id, snap_id, pol_id, job_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    s.add(SBOMUpload(id=sbom_id, application_id=uuid.uuid4(), user_id=sbom_uid or uid, format="CycloneDX", status="committed", sbom_root=sbom_root))
    s.add(VulnerabilitySnapshot(id=snap_id, snapshot_label="c04-snap", record_count=1, status=snap_status, authoritative_smt_root=vuln_root))
    s.add(SecurityPolicy(id=pol_id, name="c04-pol", max_allowed_cvss=7.0, max_allowed_cvss_int=70, policy_hash=pol_hash, is_active=pol_active))
    s.add(ProofJob(id=job_id, user_id=uid, sbom_upload_id=sbom_id, snapshot_id=snap_id, policy_id=pol_id, status=job_status, created_at=datetime.now(timezone.utc)))
    s.commit()
    return uid, job_id


def _fake_result(spec, *, verified=True, proof_path=None):
    proof_bytes = b"\x00" * spec.expected_proof_bytes
    return V2ProofResult(
        segment_id=spec.segment_id,
        protocol_version="2.0",
        depth_class=spec.depth_class,
        proof_bytes=proof_bytes,
        proof_sha256=hashlib.sha256(proof_bytes).hexdigest(),
        proof_size_bytes=len(proof_bytes),
        witness_size_bytes=1234,
        acir_sha256=spec.acir_sha256,
        vk_sha256=spec.vk_sha256,
        manifest_digest=spec.manifest_digest or "",
        verified=verified,
        elapsed_seconds=0.01,
        proof_path=proof_path,
    )


def _v2_d5_spec():
    return resolve_circuit_spec(protocol_version="2.0", segment_role="init", depth_class=5, public_input_schema_version="v2", verify_hashes=True)


def test_v2_persists_all_three_authoritative_commitments():
    sf = _make_sqlite_session_factory()
    spec = _v2_d5_spec()
    with sf() as s:
        uid, job_id = _seed_valid_records(s, sbom_root=SBOM_ROOT.upper())
        svc = V2ProverService(s, executor=lambda sp, _t: _fake_result(sp, proof_path=f"/archive/v2/{job_id}/segment_init_v2_d5.proof"))
        job = svc.process_job(job_id, spec=spec, user_id=uid)
        assert job.status == "completed"
        assert job.sbom_root == SBOM_ROOT
        assert job.vulnerability_db_root == VULN_ROOT
        assert job.policy_hash == POL_HASH
        assert job.completed_at is not None
        assert job.proof_archive_hash is not None


@pytest.mark.parametrize("bad_val", [None, "", "not-hex", "0x1234", "0x" + "z" * 64])
def test_v2_rejects_missing_or_malformed_commitments(bad_val):
    sf = _make_sqlite_session_factory()
    spec = _v2_d5_spec()
    with sf() as s:
        uid, job_id = _seed_valid_records(s, sbom_root=bad_val)
        svc = V2ProverService(s, executor=lambda sp, _t: _fake_result(sp))
        with pytest.raises(VersionDispatchError):
            svc.process_job(job_id, spec=spec, user_id=uid)
        j = s.query(ProofJob).filter(ProofJob.id == job_id).one()
        assert j.status == "pending"
        assert j.sbom_root is None


def test_v2_rejects_unfrozen_snapshot_inactive_policy_and_tenant_mismatch():
    spec = _v2_d5_spec()
    for kwargs in (
        {"snap_status": "pending"},
        {"pol_active": 0},
        {"sbom_uid": uuid.uuid4()},
    ):
        sf = _make_sqlite_session_factory()
        with sf() as s:
            uid, job_id = _seed_valid_records(s, **kwargs)
            called = []
            svc = V2ProverService(s, executor=lambda sp, _t: (called.append(1), _fake_result(sp))[1])
            with pytest.raises(VersionDispatchError):
                svc.process_job(job_id, spec=spec, user_id=uid)
            assert called == []
            assert s.query(ProofJob).filter(ProofJob.id == job_id).one().status == "pending"


def test_v2_proof_failure_and_commit_failure_leave_job_non_completed():
    sf = _make_sqlite_session_factory()
    spec = _v2_d5_spec()
    with sf() as s:
        uid, job_id = _seed_valid_records(s)
        svc_fail = V2ProverService(s, executor=lambda sp, _t: _fake_result(sp, verified=False))
        with pytest.raises(VersionDispatchError):
            svc_fail.process_job(job_id, spec=spec, user_id=uid)
        j = s.query(ProofJob).filter(ProofJob.id == job_id).one()
        assert j.status == "pending" and j.sbom_root is None

        svc_db_err = V2ProverService(s, executor=lambda sp, _t: _fake_result(sp))
        with patch.object(s, "commit", side_effect=RuntimeError("db write fail")):
            with pytest.raises(RuntimeError, match="db write fail"):
                svc_db_err.process_job(job_id, spec=spec, user_id=uid)
        j2 = s.query(ProofJob).filter(ProofJob.id == job_id).one()
        assert j2.status == "pending" and j2.sbom_root is None


def test_v2_terminal_job_rejected_and_toml_mismatch_rejected():
    sf = _make_sqlite_session_factory()
    spec = _v2_d5_spec()
    with sf() as s:
        uid, done_id = _seed_valid_records(s, job_status="completed")
        svc = V2ProverService(s, executor=lambda sp, _t: _fake_result(sp))
        with pytest.raises(VersionDispatchError, match="terminal state"):
            svc.process_job(done_id, spec=spec, user_id=uid)

        uid2, job2 = _seed_valid_records(s)
        bad_toml = f'global_sbom_root = "{OTHER_ROOT}"\npolicy_commitment_v2 = "{POL_HASH}"\n'
        with pytest.raises(VersionDispatchError, match="global_sbom_root"):
            svc.process_job(job2, spec=spec, user_id=uid2, prover_toml=bad_toml)


def test_v2_rejects_v1_spec_cross_version():
    sf = _make_sqlite_session_factory()
    v1_spec = resolve_circuit_spec(protocol_version="1.0", segment_role="init", public_input_schema_version="v1", verify_hashes=False)
    with sf() as s:
        uid, job_id = _seed_valid_records(s)
        svc = V2ProverService(s, executor=lambda sp, _t: _fake_result(sp))
        with pytest.raises(CrossVersionError):
            svc.process_job(job_id, spec=v1_spec, user_id=uid)


def test_noir_verifier_v2_rejects_missing_mismatched_commitments_mixed_chunks_and_traversal():
    sf = _make_sqlite_session_factory()
    verifier = NoirVerifier()
    with sf() as s:
        # 1. Completed V2 job with NULL commitments -> PUBLIC_INPUT_MISMATCH
        _, j_null = _seed_valid_records(s, job_status="completed")
        job_null = s.query(ProofJob).filter(ProofJob.id == j_null).one()
        job_null.proof_artifact = f"/archive/v2/{j_null}/segment_init_v2_d5.proof"
        job_null.proof_archive_hash = "a" * 64
        s.commit()
        assert verifier.verify(j_null, s, SBOM_ROOT, VULN_ROOT, POL_HASH) == PUBLIC_INPUT_MISMATCH

        # 2. Mismatched commitment -> PUBLIC_INPUT_MISMATCH
        job_null.sbom_root = OTHER_ROOT
        job_null.vulnerability_db_root = VULN_ROOT
        job_null.policy_hash = POL_HASH
        s.commit()
        assert verifier.verify(j_null, s, SBOM_ROOT, VULN_ROOT, POL_HASH) == PUBLIC_INPUT_MISMATCH

        # 3. Path traversal -> STRUCTURAL_REJECTION
        job_null.sbom_root = SBOM_ROOT
        job_null.proof_artifact = f"/archive/v2/{j_null}/../../etc/passwd.proof"
        s.commit()
        assert verifier.verify(j_null, s, SBOM_ROOT, VULN_ROOT, POL_HASH) == STRUCTURAL_REJECTION

        # 4. Mixed V1 chunks + V2 artifact -> STRUCTURAL_REJECTION
        job_null.proof_artifact = f"/archive/v2/{j_null}/segment_init_v2_d5.proof"
        s.add(ChunkProofSet(proof_job_id=j_null, chunk_index=0, total_chunks=32, component_start=0, component_count=32, status="completed"))
        s.commit()
        assert verifier.verify(j_null, s, SBOM_ROOT, VULN_ROOT, POL_HASH) == STRUCTURAL_REJECTION
