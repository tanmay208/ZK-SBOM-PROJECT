"""
MFAP 6C — Multi-Segment V2 Closure Negative Security & Failure-Recovery Tests.
(Note: Unit/orchestration tests use a deterministic fake executor strictly to test
orchestration, resumability, and fail-closed verification logic; genuine live
8-segment cryptographic proving is executed separately via real nargo + bb.)
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from policy_service.app.models.policy_models import SecurityPolicy
from sbom_service.app.models.sbom_models import SBOMUpload
from shared.crypto.version_dispatch import VersionDispatchError
from shared.database import Base
from verification_service.app.core.verifier import (
    PUBLIC_INPUT_MISMATCH,
    STRUCTURAL_REJECTION,
    VERIFIED,
    NoirVerifier,
)
from vulnerability_service.app.models.vulnerability_models import VulnerabilitySnapshot
from zkp_service.app.models.zkp_models import ChunkProofSet, ProofJob, SegmentProof, V2JobCommitment
from zkp_service.app.services.v2_prover_service import V2ProofResult, V2ProverService
from zkp_service.app.services.v2_witness_builder import (
    V2ComponentInput,
    V2PolicyInput,
    build_v2_authoritative_bundle,
)

_MANIFEST = "14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9"
_POL = V2PolicyInput(policy_id_label="c6-pol", revision=1, max_cvss_int=75, min_coverage_pct=80, allow_unscored=True, ecosystem_mask=31)
_COMPS = [
    V2ComponentInput(
        canonical_id="pkg:npm/lodash@4.17.21",
        ecosystem="npm",
        advisories=({"advisory_id": "CVE-2024-0001", "source_name": "NVD", "cvss_base_score": 5.0, "severity": "MEDIUM"},),
    ),
    V2ComponentInput(canonical_id="pkg:pypi/requests@2.32.3", ecosystem="pypi"),
]


def _make_sf():
    from shared.models.user import User
    engine = create_engine("sqlite:///:memory:")
    for tbl in Base.metadata.tables.values():
        tbl.schema = None
    for cls in (User, SBOMUpload, VulnerabilitySnapshot, SecurityPolicy, ProofJob, ChunkProofSet, SegmentProof, V2JobCommitment):
        cls.__table__.create(bind=engine, checkfirst=True)
    return sessionmaker(bind=engine)


def _seed(s, *, protocol_version=None):
    uid = uuid.uuid4()
    sbom_id, snap_id, pol_id, job_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    r1, r2, r3 = "0x" + "1" * 64, "0x" + "2" * 64, "0x" + "3" * 64
    s.add(SBOMUpload(id=sbom_id, application_id=uuid.uuid4(), user_id=uid, format="CycloneDX", status="committed", sbom_root=r1))
    s.add(VulnerabilitySnapshot(id=snap_id, snapshot_label="c6-snap", record_count=1, status="frozen", authoritative_smt_root=r2))
    s.add(SecurityPolicy(id=pol_id, name="c6-pol", max_allowed_cvss=7.5, max_allowed_cvss_int=75, policy_hash=r3, is_active=1))
    s.add(ProofJob(id=job_id, user_id=uid, sbom_upload_id=sbom_id, snapshot_id=snap_id, policy_id=pol_id, status="pending", sbom_root=r1, vulnerability_db_root=r2, policy_hash=r3, protocol_version=protocol_version, created_at=datetime.now(timezone.utc)))
    s.commit()
    return uid, job_id, r1, r2, r3


def _fake_exec_factory(*, fail_at_seg=None, calls=None):
    def _exec(spec, _toml, c_idx, s_idx, jdir):
        if calls is not None:
            calls.append((c_idx, s_idx))
        if fail_at_seg is not None and s_idx == fail_at_seg:
            raise RuntimeError(f"Simulated crash at segment {s_idx}")
        data = bytes([s_idx + 1]) * spec.expected_proof_bytes
        return V2ProofResult(
            segment_id=spec.segment_id,
            protocol_version="2.0",
            depth_class=spec.depth_class,
            proof_bytes=data,
            proof_sha256=hashlib.sha256(data).hexdigest(),
            proof_size_bytes=len(data),
            witness_size_bytes=100,
            acir_sha256=spec.acir_sha256,
            vk_sha256=spec.vk_sha256,
            manifest_digest=spec.manifest_digest or "",
            verified=True,
            elapsed_seconds=0.01,
            proof_path=None,
        )
    return _exec


def _setup_complete_job(sf, tmp_path, monkeypatch):
    repo_root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv("V2_ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setenv("V2_CIRCUITS_DIR", str(repo_root / "V2_CIRCUITS"))
    bundle = build_v2_authoritative_bundle(_COMPS, _POL, manifest_digest=_MANIFEST)
    with sf() as s:
        uid, job_id, r1, r2, r3 = _seed(s)
        svc = V2ProverService(s)
        calls = []
        job = svc.process_multisegment_job(job_id, bundle=bundle, archive_dir=tmp_path, user_id=uid, segment_executor=_fake_exec_factory(calls=calls))
        assert job.status == "completed"
        assert len(calls) == 8
    return uid, job_id, r1, r2, r3, bundle


def test_multisegment_complete_verify_and_resume_recovery(tmp_path, monkeypatch):
    repo_root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv("V2_ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setenv("V2_CIRCUITS_DIR", str(repo_root / "V2_CIRCUITS"))
    sf = _make_sf()
    bundle = build_v2_authoritative_bundle(_COMPS, _POL, manifest_digest=_MANIFEST)

    with sf() as s:
        uid, job_id, r1, r2, r3 = _seed(s)
        svc = V2ProverService(s)
        calls_1 = []
        with pytest.raises(RuntimeError, match="Simulated crash at segment 4"):
            svc.process_multisegment_job(job_id, bundle=bundle, archive_dir=tmp_path, user_id=uid, segment_executor=_fake_exec_factory(fail_at_seg=4, calls=calls_1))
        # Partial job MUST remain non-completed (canonical recoverable 'running' state) & rejected by verifier!
        job = s.query(ProofJob).filter(ProofJob.id == job_id).one()
        assert job.status == "running"
        assert NoirVerifier().verify(job_id, s, expected_sbom_root=r1, expected_vulnerability_db_root=r2, expected_policy_hash=r3) == STRUCTURAL_REJECTION

        # Resume MUST reuse segments 0..3 and execute ONLY segments 4..7!
        calls_2 = []
        job = svc.process_multisegment_job(job_id, bundle=bundle, archive_dir=tmp_path, user_id=uid, segment_executor=_fake_exec_factory(calls=calls_2))
        assert calls_2 == [(0, 4), (0, 5), (0, 6), (0, 7)]
        assert job.status == "completed"

        with patch("verification_service.app.core.v2_verifier.verify_v2_segment_proof", return_value=VERIFIED) as mock_v:
            assert NoirVerifier().verify(job_id, s, expected_sbom_root=r1, expected_vulnerability_db_root=r2, expected_policy_hash=r3) == VERIFIED
            assert mock_v.call_count == 8


@pytest.mark.parametrize("tamper", [
    "missing_seg7",
    "missing_mid4",
    "tampered_proof_bytes",
    "broken_hash_chain",
    "wrong_policy_commitment",
    "wrong_vuln_root",
    "wrong_sbom_root",
    "wrong_manifest_digest",
    "cross_chunk_components_commit",
    "legacy_v1_with_v2_artifact",
    "missing_v2_jc",
])
def test_multisegment_negative_security_matrix(tmp_path, monkeypatch, tamper):
    sf = _make_sf()
    _uid, job_id, r1, r2, r3, _bundle = _setup_complete_job(sf, tmp_path, monkeypatch)

    with sf() as s:
        job = s.query(ProofJob).filter(ProofJob.id == job_id).one()
        chunk = s.query(ChunkProofSet).filter(ChunkProofSet.proof_job_id == job_id).one()
        jc = s.query(V2JobCommitment).filter(V2JobCommitment.proof_job_id == job_id).one()
        expected = STRUCTURAL_REJECTION

        if tamper == "missing_seg7":
            s.query(SegmentProof).filter(SegmentProof.chunk_id == chunk.id, SegmentProof.segment_index == 7).delete()
        elif tamper == "missing_mid4":
            s.query(SegmentProof).filter(SegmentProof.chunk_id == chunk.id, SegmentProof.segment_index == 4).delete()
        elif tamper == "tampered_proof_bytes":
            pf = tmp_path / str(job_id) / "chunk_0_segment_3.proof"
            b = bytearray(pf.read_bytes())
            b[0] ^= 0xFF
            pf.write_bytes(bytes(b))
        elif tamper == "broken_hash_chain":
            seg5 = s.query(SegmentProof).filter(SegmentProof.chunk_id == chunk.id, SegmentProof.segment_index == 5).one()
            seg5.hash_in_commit = "0x" + "f" * 64
            expected = PUBLIC_INPUT_MISMATCH
        elif tamper == "wrong_policy_commitment":
            jc.policy_commitment_v2 = "0x" + "e" * 64
            expected = PUBLIC_INPUT_MISMATCH
        elif tamper == "wrong_vuln_root":
            r2 = "0x" + "9" * 64
            expected = PUBLIC_INPUT_MISMATCH
        elif tamper == "wrong_sbom_root":
            r1 = "0x" + "8" * 64
            expected = PUBLIC_INPUT_MISMATCH
        elif tamper == "wrong_manifest_digest":
            jc.manifest_digest = "0" * 64
            expected = PUBLIC_INPUT_MISMATCH
        elif tamper == "cross_chunk_components_commit":
            seg2 = s.query(SegmentProof).filter(SegmentProof.chunk_id == chunk.id, SegmentProof.segment_index == 2).one()
            seg2.components_commit = "0x" + "d" * 64
            expected = PUBLIC_INPUT_MISMATCH
        elif tamper == "legacy_v1_with_v2_artifact":
            job.protocol_version = "1.0"
        elif tamper == "missing_v2_jc":
            s.delete(jc)
        s.commit()

        with patch("verification_service.app.core.v2_verifier.verify_v2_segment_proof", return_value=VERIFIED):
            out = NoirVerifier().verify(job_id, s, expected_sbom_root=r1, expected_vulnerability_db_root=r2, expected_policy_hash=r3)
            assert out == expected, f"tamper={tamper}: expected {expected}, got {out}"


def test_wrong_tenant_rejected_on_multisegment_prover(tmp_path, monkeypatch):
    sf = _make_sf()
    bundle = build_v2_authoritative_bundle(_COMPS, _POL, manifest_digest=_MANIFEST)
    with sf() as s:
        _uid, job_id, *_ = _seed(s)
        svc = V2ProverService(s)
        with pytest.raises(VersionDispatchError, match="Tenant ownership mismatch"):
            svc.process_multisegment_job(job_id, bundle=bundle, archive_dir=tmp_path, user_id=uuid.uuid4(), segment_executor=_fake_exec_factory())
