"""Batch 3 focused regression tests for share lookup, log redaction, and MFAP-02-016."""

from __future__ import annotations

import logging
import os
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import jwt
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from shared.app_factory import _safe_audit_path, create_app
from shared.auth import get_current_user
from shared.database import get_session
from shared.models.user import User
from verification_service.app.api.routes.verification_routes import router as verif_router
from verification_service.app.repositories.verification_repository import VerificationRepository
from verification_service.app.services.verification_service import VerificationService


def _make_user(role: str, user_id: uuid.UUID | None = None) -> User:
    return User(
        id=user_id or uuid.uuid4(),
        username=f"user-{role}",
        role=role,
        is_active=True,
    )


def _make_share_response(share_token: str, proof_job_id: uuid.UUID, vendor_id: uuid.UUID):
    from verification_service.app.schemas.verification_schemas import ProofShareResponse

    return ProofShareResponse(
        id=uuid.uuid4(),
        proof_job_id=proof_job_id,
        vendor_id=vendor_id,
        share_token=share_token,
        recipient_role="buyer",
        recipient_user_id=None,
        is_revoked=False,
        revoked_at=None,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=72),
        created_at=datetime.now(timezone.utc),
        is_active=True,
        sbom_root="0x" + "1" * 64,
        vulnerability_db_root="0x" + "2" * 64,
        policy_hash="0x" + "3" * 64,
    )


def test_post_shares_lookup_valid_and_denied():
    app = FastAPI()
    app.include_router(verif_router)
    buyer = _make_user("buyer")
    fake_db = MagicMock()
    app.dependency_overrides[get_session] = lambda: fake_db
    app.dependency_overrides[get_current_user] = lambda: buyer
    client = TestClient(app)

    tok = "vref_" + "b" * 40
    expected = _make_share_response(tok, uuid.uuid4(), uuid.uuid4())
    with patch("verification_service.app.api.routes.verification_routes.VerificationService") as svc_cls:
        svc = svc_cls.return_value
        svc.get_share.return_value = expected
        resp = client.post("/api/v1/verification/shares/lookup", json={"share_token": tok})
        assert resp.status_code == 200
        assert resp.json()["share_token"] == tok
        svc.get_share.assert_called_once_with(
            share_token_or_id=tok,
            user_id=buyer.id,
            user_role="buyer",
        )

        # Unauthorized / wrong recipient / revoked / expired all return generic 404
        svc.get_share.return_value = None
        resp_denied = client.post("/api/v1/verification/shares/lookup", json={"share_token": tok})
        assert resp_denied.status_code == 404
        assert resp_denied.json()["detail"] == "Proof share not found or unauthorized"


def test_post_shares_lookup_rejects_extra_fields():
    app = FastAPI()
    app.include_router(verif_router)
    app.dependency_overrides[get_session] = lambda: MagicMock()
    app.dependency_overrides[get_current_user] = lambda: _make_user("buyer")
    client = TestClient(app)
    resp = client.post(
        "/api/v1/verification/shares/lookup",
        json={"share_token": "vref_" + "c" * 40, "unexpected": "x"},
    )
    assert resp.status_code == 422


def test_post_shares_lookup_requires_authentication():
    app = FastAPI()
    app.include_router(verif_router)
    app.dependency_overrides[get_session] = lambda: MagicMock()
    client = TestClient(app)
    resp = client.post("/api/v1/verification/shares/lookup", json={"share_token": "vref_" + "d" * 40})
    assert resp.status_code == 401


def test_correlation_audit_middleware_redacts_share_token_and_query(caplog, capsys):
    synthetic_tok = "vref_" + "e" * 40
    synthetic_query = "vref_" + "f" * 40
    synthetic_jwt = "eyJhbGciOiJIUzI1NiJ9.synthetic.signature"

    app = create_app(
        service_name="verification_service",
        title="Test",
        description="Test",
        domain_router=verif_router,
    )
    client = TestClient(app)
    with caplog.at_level(logging.INFO):
        resp = client.get(
            f"/api/v1/verification/shares/{synthetic_tok}?token={synthetic_query}",
            headers={"Authorization": f"Bearer {synthetic_jwt}", "X-Correlation-ID": "corr-batch3-test"},
        )
    assert resp.status_code == 401
    assert resp.headers.get("X-Correlation-ID") == "corr-batch3-test"

    # Inspect all server-side logs + captured stdout (exclude test client httpx logger)
    captured = capsys.readouterr()
    server_logs = "\n".join(r.getMessage() for r in caplog.records if not r.name.startswith("httpx"))
    combined = server_logs + "\n" + captured.out
    assert "auth_denied" in combined
    assert "/api/v1/verification/shares/{share_token_or_id}" in combined
    assert synthetic_tok not in combined
    assert synthetic_query not in combined
    assert synthetic_jwt not in combined


def test_safe_audit_path_fallback_redaction():
    req = MagicMock()
    req.scope = {}
    req.url.path = "/api/v1/verification/shares/vref_0123456789abcdef0123456789abcdef01234567"
    assert _safe_audit_path(req) == "/api/v1/verification/shares/[REDACTED]"

    req_lookup = MagicMock()
    req_lookup.scope = {}
    req_lookup.url.path = "/api/v1/verification/shares/lookup"
    assert _safe_audit_path(req_lookup) == "/api/v1/verification/shares/lookup"


def test_mfap02_016_create_proof_share_propagates_pg_lock_error():
    session = MagicMock()
    session.get_bind.return_value.dialect.name = "postgresql"
    session.execute.side_effect = RuntimeError("pg lock failure")

    repo = VerificationRepository(session)
    try:
        repo.create_proof_share(proof_job_id=uuid.uuid4(), vendor_id=uuid.uuid4())
        raise AssertionError("Expected RuntimeError to propagate on PostgreSQL")
    except RuntimeError as exc:
        assert "pg lock failure" in str(exc)
    session.rollback.assert_called_once()


def test_mfap02_016_validate_certificate_token_handles_malformed_uuid():
    secret = "s" * 40
    bad_tok = jwt.encode(
        {
            "sub": "not-a-valid-uuid",
            "iss": "antigravity-zkp-authority",
            "exp": datetime.now(timezone.utc) + timedelta(minutes=10),
        },
        secret,
        algorithm="HS256",
        headers={"kid": "v1"},
    )
    svc = VerificationService(MagicMock())
    with patch.dict(os.environ, {"CERTIFICATE_SECRET_KEY": secret}, clear=False):
        result = svc.validate_certificate_token(bad_tok)
    assert result == {
        "valid": False,
        "reason": "token_invalid",
        "certificate_id": None,
    }
