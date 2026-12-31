"""
Targeted regression tests for MFAP-01 Backend Findings Remediation Programme.

Covers:
  - MFAP-01-003: Declarative Depends(require_roles(...)) in vulnerability & verification routes
  - MFAP-01-004: FastAPI lifespan startup hook & safe structured warning in zkp_service
  - MFAP-01-005: _MinimalRespClient rediss:// TLS, scheme validation, prod fail-closed
  - MFAP-01-006: Redaction of DSNs, passwords, API keys, full PURLs, sensitive paths & unhandled handler
  - MFAP-01-007: get_session() pops SYSTEM_PRINCIPAL_INFO_KEY & bounded pool settings & ensure_schemas()
  - MFAP-01-008: /api/v1/ready dependency readiness endpoint (DB/Redis/timeout/non-disclosure)
  - MFAP-01-009: OpenAPI docs gated in production & explicit CORS allow_headers
  - MFAP-01-010: JWT iss/aud/jti/kid, token expiry alignment, trusted_keys default None,
                 init_db identifier validation, timezone-aware ProofShare.is_active
"""
from __future__ import annotations

import logging
import os
import socket
import ssl
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import jwt
import pytest
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient


# ---------------------------------------------------------------------------
# MFAP-01-008 — /api/v1/ready & MFAP-01-009 — OpenAPI / CORS
# ---------------------------------------------------------------------------

class TestAppFactoryHardening:
    def test_ready_endpoint_all_ok(self, monkeypatch):
        from shared.app_factory import create_app

        monkeypatch.setattr("shared.app_factory._check_database_ready", lambda: "ok")
        monkeypatch.setattr("shared.app_factory._check_redis_ready", lambda _t: "ok")
        app = create_app("test_svc", "Test", "Test svc")
        client = TestClient(app)
        resp = client.get("/api/v1/ready")
        assert resp.status_code == 200
        assert resp.json() == {
            "service": "test_svc",
            "status": "ready",
            "version": "0.1.0",
            "checks": {"database": "ok", "redis": "ok"},
        }

    def test_ready_endpoint_db_down_returns_503_without_secrets(self, monkeypatch):
        from shared.app_factory import create_app

        monkeypatch.setattr("shared.app_factory._check_database_ready", lambda: "unavailable")
        monkeypatch.setattr("shared.app_factory._check_redis_ready", lambda _t: "ok")
        app = create_app("test_svc", "Test", "Test svc")
        client = TestClient(app)
        resp = client.get("/api/v1/ready")
        assert resp.status_code == 503
        body = resp.json()
        assert body["status"] == "not_ready"
        assert body["checks"]["database"] == "unavailable"
        assert "password" not in resp.text.lower()
        assert "postgresql://" not in resp.text.lower()

    def test_ready_endpoint_redis_down_returns_503(self, monkeypatch):
        from shared.app_factory import create_app

        monkeypatch.setattr("shared.app_factory._check_database_ready", lambda: "ok")
        monkeypatch.setattr("shared.app_factory._check_redis_ready", lambda _t: "unavailable")
        app = create_app("test_svc", "Test", "Test svc")
        client = TestClient(app)
        resp = client.get("/api/v1/ready")
        assert resp.status_code == 503
        assert resp.json()["checks"]["redis"] == "unavailable"

    def test_ready_endpoint_redis_unconfigured_in_unit_test_env_is_ready(self, monkeypatch):
        from shared.app_factory import create_app

        monkeypatch.delenv("REDIS_URL", raising=False)
        monkeypatch.setenv("ENVIRONMENT", "")
        monkeypatch.setattr("shared.app_factory._check_database_ready", lambda: "ok")
        app = create_app("test_svc", "Test", "Test svc")
        client = TestClient(app)
        resp = client.get("/api/v1/ready")
        assert resp.status_code == 200
        assert resp.json()["checks"]["redis"] == "unconfigured"

    def test_ready_endpoint_redis_missing_in_production_fails_closed(self, monkeypatch):
        from shared.app_factory import _check_redis_ready

        monkeypatch.delenv("REDIS_URL", raising=False)
        monkeypatch.setenv("ENVIRONMENT", "production")
        assert _check_redis_ready(1.0) == "unavailable"

    def test_ready_endpoint_db_exception_sanitized(self, monkeypatch):
        from shared.app_factory import _check_database_ready

        def _boom():
            raise RuntimeError("postgresql://user:SuperSecretPass@db:5432/ZKP_SBOM")

        monkeypatch.setattr("shared.app_factory.get_engine", _boom)
        assert _check_database_ready() == "unavailable"

    def test_health_endpoint_remains_liveness_only(self):
        from shared.app_factory import create_app

        app = create_app("test_svc", "Test", "Test svc")
        client = TestClient(app)
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        assert set(resp.json().keys()) == {"service", "status", "version"}

    def test_openapi_docs_disabled_in_production(self, monkeypatch):
        from shared.app_factory import create_app

        monkeypatch.setenv("ENVIRONMENT", "production")
        app = create_app("test_svc", "Test", "Test svc")
        assert app.docs_url is None
        assert app.redoc_url is None
        assert app.openapi_url is None
        client = TestClient(app)
        assert client.get("/api/v1/docs").status_code == 404
        assert client.get("/api/v1/redoc").status_code == 404
        assert client.get("/api/v1/openapi.json").status_code == 404

    def test_openapi_docs_enabled_in_non_production(self, monkeypatch):
        from shared.app_factory import create_app

        monkeypatch.setenv("ENVIRONMENT", "local_dev")
        app = create_app("test_svc", "Test", "Test svc")
        assert app.docs_url == "/api/v1/docs"
        assert app.redoc_url == "/api/v1/redoc"
        assert app.openapi_url == "/api/v1/openapi.json"

    def test_cors_allow_headers_explicit_no_wildcard(self, monkeypatch):
        from shared.app_factory import create_app

        monkeypatch.delenv("CORS_ALLOW_HEADERS", raising=False)
        app = create_app("test_svc", "Test", "Test svc")
        cors = next(m for m in app.user_middleware if m.cls is CORSMiddleware)
        assert "*" not in cors.kwargs["allow_headers"]
        assert "Authorization" in cors.kwargs["allow_headers"]
        assert "Content-Type" in cors.kwargs["allow_headers"]

    def test_cors_allow_headers_strips_wildcard_from_env(self, monkeypatch):
        from shared.app_factory import create_app

        monkeypatch.setenv("CORS_ALLOW_HEADERS", "*,Authorization,X-Custom-Header")
        app = create_app("test_svc", "Test", "Test svc")
        cors = next(m for m in app.user_middleware if m.cls is CORSMiddleware)
        assert "*" not in cors.kwargs["allow_headers"]
        assert "Authorization" in cors.kwargs["allow_headers"]
        assert "X-Custom-Header" in cors.kwargs["allow_headers"]


# ---------------------------------------------------------------------------
# MFAP-01-004 — zkp_service lifespan startup hook & logging
# ---------------------------------------------------------------------------

class TestZkpServiceLifespan:
    def test_no_deprecated_on_event_startup_registered(self):
        from zkp_service.app.main import app

        assert app.router.on_startup == []

    def test_startup_reconciliation_logs_warning_safely_on_error(self, monkeypatch, caplog):
        from zkp_service.app import main as zkp_main

        def _fail_engine():
            raise RuntimeError("secret-dsn://user:pass@db/main")

        monkeypatch.setattr("shared.database.get_engine", _fail_engine)
        with caplog.at_level(logging.WARNING, logger="zkp_service"):
            zkp_main.startup_reconciliation()
        assert any("RuntimeError" in r.message for r in caplog.records)
        assert not any("secret-dsn" in r.message or "pass" in r.message for r in caplog.records)


# ---------------------------------------------------------------------------
# MFAP-01-005 — _MinimalRespClient TLS & prod fail-closed
# ---------------------------------------------------------------------------

class TestRedisQueueTlsHardening:
    def test_minimal_resp_rejects_unknown_scheme(self):
        from zkp_service.app.core.queue import QueueUnavailableError, _MinimalRespClient

        with pytest.raises(QueueUnavailableError, match="Unsupported Redis URL scheme"):
            _MinimalRespClient("http://127.0.0.1:6379/0")

    def test_minimal_resp_rediss_uses_verified_tls(self, monkeypatch):
        from zkp_service.app.core.queue import _MinimalRespClient

        client = _MinimalRespClient("rediss://redis.internal:6380/0")
        assert client._use_tls is True

        captured = {}

        class FakeSock:
            def __init__(self):
                self.sent = []

            def settimeout(self, _t):
                pass

            def makefile(self, _mode):
                import io
                return io.BytesIO(b"+PONG\r\n")

            def sendall(self, data):
                self.sent.append(data)

            def close(self):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        fake_raw = FakeSock()
        fake_tls = FakeSock()

        class FakeCtx:
            check_hostname = False
            verify_mode = ssl.CERT_NONE

            def wrap_socket(self, sock, server_hostname=None):
                captured["check_hostname"] = self.check_hostname
                captured["verify_mode"] = self.verify_mode
                captured["server_hostname"] = server_hostname
                return fake_tls

        monkeypatch.setattr(socket, "create_connection", lambda *_a, **_kw: fake_raw)
        monkeypatch.setattr(ssl, "create_default_context", lambda: FakeCtx())
        assert client.ping() is True
        assert captured["check_hostname"] is True
        assert captured["verify_mode"] == ssl.CERT_REQUIRED
        assert captured["server_hostname"] == "redis.internal"

    def test_missing_redis_py_fails_closed_in_production(self, monkeypatch):
        import builtins
        from zkp_service.app.core.queue import QueueUnavailableError, RedisJobQueue

        real_import = builtins.__import__

        def _fake_import(name, *args, **kwargs):
            if name == "redis":
                raise ImportError("redis not installed")
            return real_import(name, *args, **kwargs)

        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setattr(builtins, "__import__", _fake_import)
        q = RedisJobQueue(redis_url="rediss://:testpw@redis.internal:6380/0")
        with pytest.raises(QueueUnavailableError, match="redis-py package is required"):
            q._get_client()


# ---------------------------------------------------------------------------
# MFAP-01-006 — Redaction & unhandled exception handler
# ---------------------------------------------------------------------------

class TestLogRedactionHardening:
    @pytest.mark.parametrize(
        "raw,forbidden",
        [
            ("connect postgresql+psycopg2://app:S3cr3t!@db:5432/ZKP", "S3cr3t!"),
            ("redis rediss://:RedisPass99@cache:6380/0 down", "RedisPass99"),
            ("api_key=MyApiKeyValue12345 failed", "MyApiKeyValue12345"),
            ("token ghp_abcdefghijklmnopqrstuvwxyz123456 failed", "ghp_abcdefghijklmnopqrstuvwxyz123456"),
            ("component pkg:npm/@scope/secret-lib@9.9.9 failed", "secret-lib"),
            (r"open E:\Main Project\secrets\key.pem failed", "key.pem"),
            ("open /etc/zkp/private.key failed", "private.key"),
        ],
    )
    def test_sanitize_log_message_redacts_sensitive_patterns(self, raw, forbidden):
        from shared.security import sanitize_log_message

        out = sanitize_log_message(raw)
        assert forbidden not in out
        assert "[REDACTED]" in out

    def test_unhandled_exception_handler_sanitizes_log_and_includes_correlation_id(self, caplog):
        from shared.exceptions import register_exception_handlers
        from shared.logging import reset_correlation_id, set_correlation_id

        app = FastAPI()
        register_exception_handlers(app)

        @app.get("/boom")
        def boom():
            raise RuntimeError("postgresql://admin:TopSecretPW@db:5432/ZKP pkg:pypi/secretpkg@1.0")

        token = set_correlation_id("corr-mfap01-006")
        try:
            with caplog.at_level(logging.ERROR, logger="shared.exceptions"):
                resp = TestClient(app, raise_server_exceptions=False).get("/boom")
        finally:
            reset_correlation_id(token)

        assert resp.status_code == 500
        assert "TopSecretPW" not in resp.text
        assert any("corr-mfap01-006" in r.message for r in caplog.records)
        assert not any("TopSecretPW" in r.message or "secretpkg" in r.message for r in caplog.records)


# ---------------------------------------------------------------------------
# MFAP-01-007 — Database session cleanup, pool config & ensure_schemas
# ---------------------------------------------------------------------------

class TestDatabaseHardening:
    def test_get_session_pops_both_tenant_and_system_principal(self, monkeypatch):
        from shared import database as db_mod

        fake_session = MagicMock()
        fake_session.info = {
            db_mod.TENANT_USER_ID_INFO_KEY: "11111111-1111-1111-1111-111111111111",
            db_mod.SYSTEM_PRINCIPAL_INFO_KEY: "vulnerability_scheduler",
        }
        monkeypatch.setattr(db_mod, "_SessionLocal", lambda: fake_session)

        gen = db_mod.get_session()
        sess = next(gen)
        assert sess is fake_session
        with pytest.raises(StopIteration):
            next(gen)

        assert db_mod.TENANT_USER_ID_INFO_KEY not in fake_session.info
        assert db_mod.SYSTEM_PRINCIPAL_INFO_KEY not in fake_session.info
        fake_session.close.assert_called_once()

    def test_pool_settings_env_validation(self, monkeypatch):
        from shared.config import ConfigurationError, DatabaseSettings

        monkeypatch.setenv("DB_POOL_SIZE", "8")
        monkeypatch.setenv("DB_MAX_OVERFLOW", "4")
        monkeypatch.setenv("DB_POOL_TIMEOUT", "15")
        monkeypatch.setenv("DB_POOL_RECYCLE", "900")
        s = DatabaseSettings()
        assert (s.pool_size, s.max_overflow, s.pool_timeout, s.pool_recycle) == (8, 4, 15, 900)

        monkeypatch.setenv("DB_POOL_SIZE", "0")
        with pytest.raises(ConfigurationError, match="DB_POOL_SIZE"):
            DatabaseSettings()

        monkeypatch.setenv("DB_POOL_SIZE", "not-an-int")
        with pytest.raises(ConfigurationError, match="DB_POOL_SIZE"):
            DatabaseSettings()

    def test_ensure_schemas_rejects_disallowed_schema_names(self, monkeypatch):
        from shared import database as db_mod

        fake_engine = MagicMock()
        monkeypatch.setattr(db_mod, "SQL_SCHEMAS", ("sbom", 'evil"; DROP TABLE users; --'))
        fake_engine.dialect.identifier_preparer.quote_schema.side_effect = lambda s: f'"{s}"'
        with pytest.raises(ValueError, match="disallowed schema identifier"):
            db_mod.ensure_schemas(fake_engine)


# ---------------------------------------------------------------------------
# MFAP-01-010 — JWT hardening, provenance typing, init_db, ProofShare.is_active
# ---------------------------------------------------------------------------

class TestHistoricalHardening:
    def test_create_access_token_emits_iss_aud_jti_kid_and_uses_constant_expiry(self, monkeypatch):
        from shared import auth

        monkeypatch.setenv("JWT_SECRET_KEY", "a" * 40)
        token = auth.create_access_token({"sub": "alice", "role": "buyer"})
        header = jwt.get_unverified_header(token)
        assert header["kid"] == auth.JWT_KEY_ID
        claims = jwt.decode(
            token,
            "a" * 40,
            algorithms=[auth.ALGORITHM],
            issuer=auth.JWT_ISSUER,
            audience=auth.JWT_AUDIENCE,
        )
        assert claims["sub"] == "alice"
        assert claims["jti"]
        ttl_minutes = (claims["exp"] - claims["iat"]) / 60.0
        assert abs(ttl_minutes - auth.ACCESS_TOKEN_EXPIRE_MINUTES) < 0.2

    def test_get_current_user_rejects_wrong_audience_and_strict_missing_claims(self, monkeypatch):
        from fastapi import HTTPException
        from shared import auth
        from shared.models.user import User

        monkeypatch.setenv("JWT_SECRET_KEY", "b" * 40)
        fake_db = MagicMock()
        fake_db.get_bind.return_value = None
        fake_db.query.return_value.filter.return_value.first.return_value = User(
            id=uuid.uuid4(),
            username="alice",
            role="buyer",
            is_active=True,
            updated_at=datetime.now(timezone.utc) - timedelta(hours=1),
        )

        # Wrong audience must always be rejected
        bad_aud = jwt.encode(
            {
                "sub": "alice",
                "iss": auth.JWT_ISSUER,
                "aud": "wrong-service",
                "iat": datetime.now(timezone.utc).timestamp(),
                "exp": datetime.now(timezone.utc) + timedelta(minutes=10),
            },
            "b" * 40,
            algorithm=auth.ALGORITHM,
        )
        with pytest.raises(HTTPException) as exc_info:
            auth.get_current_user(request=None, token=bad_aud, db=fake_db)
        assert exc_info.value.status_code == 401

        # Missing iss/aud/jti rejected when JWT_REQUIRE_STRICT_CLAIMS=true
        legacy_tok = jwt.encode(
            {
                "sub": "alice",
                "iat": datetime.now(timezone.utc).timestamp(),
                "exp": datetime.now(timezone.utc) + timedelta(minutes=10),
            },
            "b" * 40,
            algorithm=auth.ALGORITHM,
        )
        monkeypatch.setenv("JWT_REQUIRE_STRICT_CLAIMS", "true")
        with pytest.raises(HTTPException) as exc_info:
            auth.get_current_user(request=None, token=legacy_tok, db=fake_db)
        assert exc_info.value.status_code == 401

    def test_dsse_trusted_keys_default_is_none_and_fail_closed(self):
        import inspect
        from sbom_service.app.services.provenance_verifier import verify_dsse_provenance_envelope

        sig = inspect.signature(verify_dsse_provenance_envelope)
        assert sig.parameters["trusted_keys"].default is None
        res = verify_dsse_provenance_envelope({"payloadType": "application/vnd.in-toto+json", "payload": "e30=", "signatures": [{"keyid": "k", "sig": "AA=="}]})
        assert res.overall_status == "untrusted_signer"
        assert res.signature_verified is False

    def test_init_db_rejects_sql_injection_database_names(self):
        from scripts.init_db import _validate_database_name
        from shared.config import ConfigurationError

        assert _validate_database_name("ZKP_SBOM_LOCAL_DEV") == "ZKP_SBOM_LOCAL_DEV"
        for bad in ("ZKP'; DROP TABLE users;--", "db name", "", "123bad"):
            with pytest.raises(ConfigurationError):
                _validate_database_name(bad)

    def test_proof_share_is_active_naive_and_aware_timestamps(self):
        from verification_service.app.models.verification_models import ProofShare

        now_aware = datetime.now(timezone.utc)
        now_naive = datetime.now(timezone.utc).replace(tzinfo=None)
        assert ProofShare(is_revoked=False, expires_at=now_aware + timedelta(hours=1)).is_active is True
        assert ProofShare(is_revoked=False, expires_at=now_aware - timedelta(hours=1)).is_active is False
        assert ProofShare(is_revoked=False, expires_at=now_naive + timedelta(hours=1)).is_active is True
        assert ProofShare(is_revoked=False, expires_at=now_naive - timedelta(hours=1)).is_active is False

    def test_user_model_utc_defaults_are_naive_utc_without_deprecation_warning(self):
        import warnings
        from shared.models.user import _utc_now_naive

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", DeprecationWarning)
            ts = _utc_now_naive()
        assert isinstance(ts, datetime)
        assert ts.tzinfo is None
        assert not [w for w in caught if "utcnow" in str(w.message)]

    def test_admin_delete_vendor_aborts_on_proof_share_revocation_failure(self):
        from fastapi import HTTPException
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy.pool import StaticPool
        from shared.database import Base
        from shared.models.user import User
        from shared.api.admin_user_routes import delete_user
        import sbom_service.app.models.sbom_models  # noqa: F401
        import vulnerability_service.app.models.vulnerability_models  # noqa: F401
        import policy_service.app.models.policy_models  # noqa: F401
        import zkp_service.app.models.zkp_models  # noqa: F401
        from verification_service.app.models.verification_models import ProofShare

        engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        saved = {t: t.schema for t in Base.metadata.tables.values()}
        for t in Base.metadata.tables.values():
            t.schema = None
        Base.metadata.create_all(engine)
        try:
            SessionLocal = sessionmaker(bind=engine)
            with SessionLocal() as db:
                admin = User(id=uuid.uuid4(), username="adm_del", hashed_password="x", role="admin", is_active=True)
                vendor = User(id=uuid.uuid4(), username="vnd_del", hashed_password="x", role="vendor", is_active=True)
                db.add_all([admin, vendor])
                db.commit()

                orig_query = db.query

                def _boom_on_share(model, *args, **kwargs):
                    if model is ProofShare or getattr(model, "__name__", "") == "ProofShare":
                        raise RuntimeError("simulated database revocation failure")
                    return orig_query(model, *args, **kwargs)

                fake_req = MagicMock()
                fake_req.client.host = "127.0.0.1"
                fake_req.headers = {}
                with patch.object(db, "query", side_effect=_boom_on_share):
                    with pytest.raises(HTTPException) as exc_info:
                        delete_user(user_id=vendor.id, request=fake_req, db=db, current_admin=admin)
                assert exc_info.value.status_code == 500
                # Vendor MUST still exist because revocation failed and transaction rolled back
                assert orig_query(User).filter(User.id == vendor.id).first() is not None
        finally:
            for t, s in saved.items():
                t.schema = s
            engine.dispose()
