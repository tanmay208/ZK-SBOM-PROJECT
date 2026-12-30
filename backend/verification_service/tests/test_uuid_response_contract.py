"""
Focused Regression Tests for MFAP-06 UUID Response Contract & Proof-Share Integrity.

Verifies that persisted user-identifier response fields accept valid RFC-4122 UUIDs
of any version (including seeded non-v4 UUIDs), preserve exact values, still reject
invalid UUID strings, and allow POST /api/v1/verification/shares to return HTTP 201
without post-commit serialization failure.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from shared.auth import get_current_user
from shared.database import Base, get_session
from verification_service.app.api.routes.verification_routes import router as verification_router
from verification_service.app.models.verification_models import ProofShare
from verification_service.app.schemas.verification_schemas import (
    ProofShareResponse,
    VerificationCertificateResponse,
)
from zkp_service.app.models.zkp_models import ProofJob

_NON_V4_VENDOR = uuid.UUID("37000000-0000-0000-0000-000000000001")
_NON_V4_RECIPIENT = uuid.UUID("37000000-0000-0000-0000-000000000003")
_NON_V4_ADMIN = uuid.UUID("37000000-0000-0000-0000-000000000005")
_V4_VENDOR = uuid.uuid4()


def _base_share_kwargs(**overrides):
    data = {
        "id": uuid.uuid4(),
        "proof_job_id": uuid.uuid4(),
        "vendor_id": _V4_VENDOR,
        "share_token": "tok_" + "a" * 32,
        "recipient_role": "buyer",
        "recipient_user_id": None,
        "is_revoked": False,
        "revoked_at": None,
        "expires_at": None,
        "created_at": datetime.now(timezone.utc),
        "is_active": True,
        "sbom_root": "0x" + "1" * 64,
        "vulnerability_db_root": "0x" + "2" * 64,
        "policy_hash": "0x" + "3" * 64,
    }
    data.update(overrides)
    return data


class TestUuidResponseSchemas:
    def test_accepts_uuid4_vendor_id(self):
        resp = ProofShareResponse(**_base_share_kwargs(vendor_id=_V4_VENDOR))
        assert resp.vendor_id == _V4_VENDOR
        assert resp.model_dump(mode="json")["vendor_id"] == str(_V4_VENDOR)

    def test_accepts_non_v4_vendor_id_and_preserves_exact_value(self):
        resp = ProofShareResponse(**_base_share_kwargs(vendor_id=_NON_V4_VENDOR))
        assert resp.vendor_id == _NON_V4_VENDOR
        assert resp.model_dump(mode="json")["vendor_id"] == "37000000-0000-0000-0000-000000000001"

    def test_accepts_non_v4_recipient_and_revoked_by(self):
        resp = ProofShareResponse(**_base_share_kwargs(vendor_id=_NON_V4_VENDOR, recipient_user_id=_NON_V4_RECIPIENT))
        assert resp.recipient_user_id == _NON_V4_RECIPIENT

        cert_resp = VerificationCertificateResponse(
            id=uuid.uuid4(),
            verification_request_id=uuid.uuid4(),
            sbom_root="0x" + "1" * 64,
            vulnerability_db_root="0x" + "2" * 64,
            policy_hash="0x" + "3" * 64,
            issued_at=datetime.now(timezone.utc),
            is_revoked=True,
            revoked_at=datetime.now(timezone.utc),
            revoked_by=_NON_V4_ADMIN,
        )
        assert cert_resp.revoked_by == _NON_V4_ADMIN
        assert cert_resp.model_dump(mode="json")["revoked_by"] == "37000000-0000-0000-0000-000000000005"

    @pytest.mark.parametrize("bad_uuid", ["not-a-uuid", "12345", "", "37000000-0000-0000-0000-zzzzzzzzzzzz"])
    def test_rejects_invalid_uuid_strings(self, bad_uuid):
        with pytest.raises(ValidationError):
            ProofShareResponse(**_base_share_kwargs(vendor_id=bad_uuid))
        with pytest.raises(ValidationError):
            ProofShareResponse(**_base_share_kwargs(recipient_user_id=bad_uuid))
        with pytest.raises(ValidationError):
            VerificationCertificateResponse(
                id=uuid.uuid4(),
                verification_request_id=uuid.uuid4(),
                sbom_root="0x" + "1" * 64,
                vulnerability_db_root="0x" + "2" * 64,
                policy_hash="0x" + "3" * 64,
                issued_at=datetime.now(timezone.utc),
                revoked_by=bad_uuid,
            )


class TestProofShareRouteWithNonV4Vendor:
    @pytest.fixture()
    def route_env(self):
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
            execution_options={
                "schema_translate_map": {
                    "sbom": None,
                    "vulnerability": None,
                    "policy": None,
                    "zkp": None,
                    "verification": None,
                    "public": None,
                }
            },
        )
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
        db = Session()

        job = ProofJob(
            id=uuid.uuid4(),
            user_id=_NON_V4_VENDOR,
            sbom_upload_id=uuid.uuid4(),
            snapshot_id=uuid.uuid4(),
            policy_id=uuid.uuid4(),
            status="completed",
            protocol_version="2.0",
            sbom_root="0x" + "1" * 64,
            vulnerability_db_root="0x" + "2" * 64,
            policy_hash="0x" + "3" * 64,
            created_at=datetime.now(timezone.utc),
        )
        db.add(job)
        db.commit()

        app = FastAPI()
        app.include_router(verification_router)
        app.dependency_overrides[get_session] = lambda: (yield db)

        def make_client(user_id, role):
            app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(
                id=user_id, username=f"u_{role}", role=role, is_active=True
            )
            return TestClient(app)

        try:
            yield db, job, make_client
        finally:
            db.close()
            engine.dispose()

    def test_route_returns_201_and_persists_single_share_for_non_v4_vendor(self, route_env):
        db, job, make_client = route_env
        client = make_client(_NON_V4_VENDOR, "vendor")
        resp = client.post(
            "/api/v1/verification/shares",
            json={"proof_job_id": str(job.id), "recipient_role": "buyer", "expires_in_hours": 24},
        )
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["vendor_id"] == str(_NON_V4_VENDOR)
        assert body["proof_job_id"] == str(job.id)
        assert body["is_active"] is True

        rows = db.query(ProofShare).filter_by(proof_job_id=job.id).all()
        assert len(rows) == 1
        assert rows[0].vendor_id == _NON_V4_VENDOR

    def test_route_denies_other_vendor_and_creates_no_share(self, route_env):
        db, job, make_client = route_env
        other_vendor = make_client(uuid.uuid4(), "vendor")
        resp = other_vendor.post(
            "/api/v1/verification/shares",
            json={"proof_job_id": str(job.id), "recipient_role": "buyer"},
        )
        assert resp.status_code == 403
        assert db.query(ProofShare).filter_by(proof_job_id=job.id).count() == 0

    def test_route_denies_buyer_and_creates_no_share(self, route_env):
        db, job, make_client = route_env
        buyer = make_client(uuid.uuid4(), "buyer")
        resp = buyer.post(
            "/api/v1/verification/shares",
            json={"proof_job_id": str(job.id), "recipient_role": "buyer"},
        )
        assert resp.status_code == 403
        assert db.query(ProofShare).filter_by(proof_job_id=job.id).count() == 0
