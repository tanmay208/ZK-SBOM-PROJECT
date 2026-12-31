"""
Focused Regression Tests for Certificate Policy Identity Binding (MFAP-01).

Verifies that VerificationRepository._sign_and_attach_certificate() binds certificate
claims strictly to the ProofJob's exact policy_id — never an arbitrary duplicate
policy sharing the same policy_hash — and fails closed on missing/mismatched policy.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import jwt
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from policy_service.app.models.policy_models import SecurityPolicy
from shared.database import Base
from verification_service.app.models.verification_models import VerificationCertificate, VerificationRequest
from verification_service.app.repositories.verification_repository import VerificationRepository
from verification_service.app.schemas.verification_schemas import VerifyProofRequest
from zkp_service.app.models.zkp_models import ProofJob

_CERT_SECRET = "unit_test_cert_secret_key_for_policy_identity_binding_012345"
_SHARED_HASH = "0x08e0852a9efbf4ac2ebe63a6ca13353c75994d4125e62c2da2340a1e219154e4"
_SBOM_ROOT = "0x" + "1" * 64
_VULN_ROOT = "0x" + "2" * 64


@pytest.fixture()
def db_session(monkeypatch):
    monkeypatch.setenv("CERTIFICATE_SECRET_KEY", _CERT_SECRET)
    monkeypatch.setenv("CERTIFICATE_ACTIVE_KID", "v1")
    monkeypatch.delenv("CERTIFICATE_SECRET_KEYS", raising=False)

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    with engine.connect() as conn:
        for schema in ("sbom", "vulnerability", "policy", "zkp", "verification", "public"):
            conn.execute(text(f"ATTACH DATABASE ':memory:' AS {schema}"))
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    session = Session()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _seed_policies_and_job(db_session, *, job_policy_id, protocol_version="2.0"):
    user_id = uuid.uuid4()
    sbom_id = uuid.uuid4()
    snap_id = uuid.uuid4()
    job_id = uuid.uuid4()

    job = ProofJob(
        id=job_id,
        user_id=user_id,
        sbom_upload_id=sbom_id,
        snapshot_id=snap_id,
        policy_id=job_policy_id,
        status="completed",
        protocol_version=protocol_version,
        sbom_root=_SBOM_ROOT,
        vulnerability_db_root=_VULN_ROOT,
        policy_hash=_SHARED_HASH,
        created_at=datetime.now(timezone.utc),
    )
    db_session.add(job)
    db_session.commit()
    return user_id, job


def test_duplicate_hash_inactive_inserted_first_binds_exact_job_policy(db_session):
    inactive_dup = SecurityPolicy(
        id=uuid.UUID("edb597b3-2583-4d37-b9f5-7db236669d0a"),
        name="demo_strict_cvss_policy",
        max_allowed_cvss=7.0,
        max_allowed_cvss_int=70,
        policy_hash=_SHARED_HASH,
        is_active=0,
    )
    active_job_pol = SecurityPolicy(
        id=uuid.UUID("cbfe2864-3d7e-4b21-a045-ba5b26025eaf"),
        name="juice_shop_expo_strict_policy",
        max_allowed_cvss=7.0,
        max_allowed_cvss_int=70,
        policy_hash=_SHARED_HASH,
        is_active=1,
    )
    # Insert inactive duplicate FIRST so hash-only .first() would pick the wrong row
    db_session.add(inactive_dup)
    db_session.add(active_job_pol)
    db_session.commit()

    user_id, job = _seed_policies_and_job(db_session, job_policy_id=active_job_pol.id, protocol_version="2.0")
    repo = VerificationRepository(db_session)
    req = VerifyProofRequest(
        proof_job_id=job.id,
        sbom_root=_SBOM_ROOT,
        vulnerability_db_root=_VULN_ROOT,
        policy_hash=_SHARED_HASH,
    )
    rec = repo.create_verification_record(req, "verified", user_id)
    cert = db_session.query(VerificationCertificate).filter_by(verification_request_id=rec.id).one()

    decoded = jwt.decode(cert.certificate_data, _CERT_SECRET, algorithms=["HS256"])
    assert decoded["policy_id"] == str(active_job_pol.id)
    assert decoded["policy_id"] != str(inactive_dup.id)
    assert decoded["proof_job_id"] == str(job.id)
    assert decoded["policy_digest_v2"].startswith("0x")


def test_duplicate_hash_active_other_cannot_replace_job_policy(db_session):
    active_other = SecurityPolicy(
        id=uuid.uuid4(),
        name="other_active_same_hash",
        max_allowed_cvss=7.0,
        max_allowed_cvss_int=70,
        policy_hash=_SHARED_HASH,
        is_active=1,
    )
    active_job_pol = SecurityPolicy(
        id=uuid.uuid4(),
        name="exact_job_active_policy",
        max_allowed_cvss=7.0,
        max_allowed_cvss_int=70,
        policy_hash=_SHARED_HASH,
        is_active=1,
    )
    db_session.add(active_other)
    db_session.add(active_job_pol)
    db_session.commit()

    user_id, job = _seed_policies_and_job(db_session, job_policy_id=active_job_pol.id, protocol_version="2.0")
    repo = VerificationRepository(db_session)
    req = VerifyProofRequest(
        proof_job_id=job.id,
        sbom_root=_SBOM_ROOT,
        vulnerability_db_root=_VULN_ROOT,
        policy_hash=_SHARED_HASH,
    )
    rec = repo.create_verification_record(req, "verified", user_id)
    cert = db_session.query(VerificationCertificate).filter_by(verification_request_id=rec.id).one()

    decoded = jwt.decode(cert.certificate_data, _CERT_SECRET, algorithms=["HS256"])
    assert decoded["policy_id"] == str(active_job_pol.id)
    assert decoded["policy_id"] != str(active_other.id)


def test_missing_exact_job_policy_fails_closed(db_session):
    # Insert another policy with the SAME hash — must NEVER be substituted!
    decoy = SecurityPolicy(
        id=uuid.uuid4(),
        name="decoy_same_hash",
        max_allowed_cvss=7.0,
        max_allowed_cvss_int=70,
        policy_hash=_SHARED_HASH,
        is_active=1,
    )
    db_session.add(decoy)
    db_session.commit()

    missing_policy_id = uuid.uuid4()
    user_id, job = _seed_policies_and_job(db_session, job_policy_id=missing_policy_id, protocol_version="2.0")
    repo = VerificationRepository(db_session)
    req = VerifyProofRequest(
        proof_job_id=job.id,
        sbom_root=_SBOM_ROOT,
        vulnerability_db_root=_VULN_ROOT,
        policy_hash=_SHARED_HASH,
    )
    with pytest.raises(ValueError, match="could not be resolved"):
        repo.create_verification_record(req, "verified", user_id)


def test_policy_hash_mismatch_fails_closed(db_session):
    wrong_hash_pol = SecurityPolicy(
        id=uuid.uuid4(),
        name="tampered_hash_policy",
        max_allowed_cvss=7.0,
        max_allowed_cvss_int=70,
        policy_hash="0x" + "9" * 64,
        is_active=1,
    )
    db_session.add(wrong_hash_pol)
    db_session.commit()

    user_id, job = _seed_policies_and_job(db_session, job_policy_id=wrong_hash_pol.id, protocol_version="2.0")
    repo = VerificationRepository(db_session)
    req = VerifyProofRequest(
        proof_job_id=job.id,
        sbom_root=_SBOM_ROOT,
        vulnerability_db_root=_VULN_ROOT,
        policy_hash=_SHARED_HASH,
    )
    with pytest.raises(ValueError, match="Policy hash mismatch"):
        repo.create_verification_record(req, "verified", user_id)


def test_v1_job_duplicate_hash_also_binds_exact_job_policy(db_session):
    inactive_dup = SecurityPolicy(
        id=uuid.uuid4(),
        name="v1_inactive_dup",
        max_allowed_cvss=7.0,
        max_allowed_cvss_int=70,
        policy_hash=_SHARED_HASH,
        is_active=0,
    )
    active_job_pol = SecurityPolicy(
        id=uuid.uuid4(),
        name="v1_exact_active",
        max_allowed_cvss=7.0,
        max_allowed_cvss_int=70,
        policy_hash=_SHARED_HASH,
        is_active=1,
    )
    db_session.add(inactive_dup)
    db_session.add(active_job_pol)
    db_session.commit()

    user_id, job = _seed_policies_and_job(db_session, job_policy_id=active_job_pol.id, protocol_version="1.0")
    repo = VerificationRepository(db_session)
    req = VerifyProofRequest(
        proof_job_id=job.id,
        sbom_root=_SBOM_ROOT,
        vulnerability_db_root=_VULN_ROOT,
        policy_hash=_SHARED_HASH,
    )
    rec = repo.create_verification_record(req, "verified", user_id)
    cert = db_session.query(VerificationCertificate).filter_by(verification_request_id=rec.id).one()

    decoded = jwt.decode(cert.certificate_data, _CERT_SECRET, algorithms=["HS256"])
    assert decoded["policy_id"] == str(active_job_pol.id)
    assert decoded["proof_job_id"] == str(job.id)
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(cert.certificate_data, "wrong_secret_key_that_must_fail_012345", algorithms=["HS256"])


def test_update_verification_record_binds_exact_job_policy(db_session):
    inactive_dup = SecurityPolicy(
        id=uuid.uuid4(),
        name="upd_inactive_dup",
        max_allowed_cvss=7.0,
        max_allowed_cvss_int=70,
        policy_hash=_SHARED_HASH,
        is_active=0,
    )
    active_job_pol = SecurityPolicy(
        id=uuid.uuid4(),
        name="upd_exact_active",
        max_allowed_cvss=7.0,
        max_allowed_cvss_int=70,
        policy_hash=_SHARED_HASH,
        is_active=1,
    )
    db_session.add(inactive_dup)
    db_session.add(active_job_pol)
    db_session.commit()

    user_id, job = _seed_policies_and_job(db_session, job_policy_id=active_job_pol.id, protocol_version="2.0")
    req_rec = VerificationRequest(
        sbom_root=_SBOM_ROOT,
        vulnerability_db_root=_VULN_ROOT,
        policy_hash=_SHARED_HASH,
        proof_job_id=job.id,
        result="record_mismatch",
        user_id=user_id,
    )
    db_session.add(req_rec)
    db_session.commit()

    repo = VerificationRepository(db_session)
    updated = repo.update_verification_record(req_rec, "verified")
    cert = db_session.query(VerificationCertificate).filter_by(verification_request_id=updated.id).one()

    decoded = jwt.decode(cert.certificate_data, _CERT_SECRET, algorithms=["HS256"])
    assert decoded["policy_id"] == str(active_job_pol.id)
    assert decoded["policy_id"] != str(inactive_dup.id)
