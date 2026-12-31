"""
Security regression tests for MFAP-01-ENV-08 hardening:
  - Phase 1: 7 least-privilege service-to-role enforcement & no postgres fallback in prod
  - Phase 2: Redis TLS cert-verification bypass blocking, auth requirement & error redaction
  - Phase 3: Strict JWT helper, nbf type/future rejection, algorithm/kid enforcement
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import jwt
import pytest
from fastapi import HTTPException

import shared.auth as auth
from shared.config import (
    SERVICE_RUNTIME_ROLES,
    ConfigurationError,
    DatabaseSettings,
    validate_config,
    validate_redis_url,
    validate_service_db_role,
)
from shared.models.user import User
from shared.rate_limit import RateLimitBackendUnavailable, _get_redis_client
from zkp_service.app.core.queue import QueueUnavailableError, RedisJobQueue


class TestServiceIdentityEnforcement:
    def test_all_seven_service_mappings_valid(self):
        assert len(SERVICE_RUNTIME_ROLES) == 7
        for svc, role in SERVICE_RUNTIME_ROLES.items():
            assert validate_service_db_role(role, service_name=svc, environment="production") == role
            assert validate_service_db_role(f"{role}.projref", service_name=svc, environment="production") == role

    def test_rejects_privileged_roles_in_production(self):
        for priv in ("postgres", "postgres.projref", "supabase_admin", "rdsadmin"):
            with pytest.raises(ConfigurationError, match="prohibited"):
                validate_service_db_role(priv, environment="production")

    def test_rejects_cross_service_role_mismatch(self):
        with pytest.raises(ConfigurationError, match="must use least-privilege role 'zkp_sbom_role'"):
            validate_service_db_role("zkp_vuln_role", service_name="sbom_service", environment="production")
        with pytest.raises(ConfigurationError, match="zkp_vuln_scheduler_role"):
            validate_service_db_role("zkp_vuln_role", service_name="vulnerability_worker", environment="stage_g")

    def test_validate_config_blocks_postgres_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        import secrets
        monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(32))
        monkeypatch.setenv("CERTIFICATE_SECRET_KEY", secrets.token_urlsafe(32))
        monkeypatch.setenv("REDIS_URL", "rediss://:pw@cache.internal:6380/0")
        monkeypatch.setenv("CRYPTO_PROFILE", "prod")
        db = DatabaseSettings(host="db.internal", port=5432, user="postgres", password="p" * 16, name="postgres", ssl_mode="require")
        with pytest.raises(ConfigurationError, match="Privileged database role"):
            validate_config(db)


class TestRedisTlsAndRedaction:
    def test_rejects_insecure_tls_query_params_and_missing_auth(self):
        for bad in (
            "rediss://cache.internal:6380/0",
            "rediss://:pw@cache.internal:6380/0?ssl_cert_reqs=none",
            "rediss://:pw@cache.internal:6380/0?ssl_cert_reqs=optional",
            "rediss://:pw@cache.internal:6380/0?ssl_check_hostname=false",
            "redis://cache.internal:6379/0",
        ):
            with pytest.raises(ConfigurationError):
                validate_redis_url(bad, environment="production", require_explicit=True)

        assert (
            validate_redis_url("rediss://:strongpw@cache.internal:6380/0?ssl_cert_reqs=required", environment="production", require_explicit=True)
            == "rediss://:strongpw@cache.internal:6380/0?ssl_cert_reqs=required"
        )

    def test_rate_limiter_client_blocks_disabled_tls_verify(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        with pytest.raises(RateLimitBackendUnavailable, match="TLS verification"):
            _get_redis_client("rediss://:pw@cache.internal:6380/0?ssl_cert_reqs=none")

    def test_queue_client_blocks_unauthenticated_rediss_and_redacts_ping_error(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        q_bad = RedisJobQueue(redis_url="rediss://cache.internal:6380/0")
        with pytest.raises(QueueUnavailableError, match="authentication"):
            q_bad._get_client()

        mock_client = MagicMock()
        mock_client.ping.side_effect = RuntimeError("secret-redis-password-leak")
        q = RedisJobQueue(redis_url="rediss://:secret-redis-password-leak@cache.internal:6380/0", client=mock_client)
        with pytest.raises(QueueUnavailableError) as exc_info:
            q.ping()
        assert "secret-redis-password-leak" not in str(exc_info.value)
        assert "RuntimeError" in str(exc_info.value)


class TestStrictJwtHardening:
    def test_is_strict_jwt_enabled_and_nbf_validation(self, monkeypatch):
        monkeypatch.delenv("JWT_REQUIRE_STRICT_CLAIMS", raising=False)
        assert auth.is_strict_jwt_enabled() is False
        monkeypatch.setenv("JWT_REQUIRE_STRICT_CLAIMS", "true")
        assert auth.is_strict_jwt_enabled() is True

        monkeypatch.setenv("JWT_SECRET_KEY", "s" * 40)
        user = User(id=uuid.uuid4(), username="bob", role="buyer", is_active=True, updated_at=datetime.now(timezone.utc) - timedelta(hours=1))
        db = MagicMock()
        db.get_bind.return_value.dialect.name = "sqlite"
        db.query.return_value.filter.return_value.first.return_value = user
        now = datetime.now(timezone.utc)

        tok_bool_nbf = jwt.encode(
            {"sub": "bob", "iss": auth.JWT_ISSUER, "aud": auth.JWT_AUDIENCE, "jti": "j1", "iat": now.timestamp(), "exp": now + timedelta(minutes=10), "nbf": True},
            "s" * 40, algorithm="HS256", headers={"kid": auth.JWT_KEY_ID},
        )
        tok_future_nbf = jwt.encode(
            {"sub": "bob", "iss": auth.JWT_ISSUER, "aud": auth.JWT_AUDIENCE, "jti": "j2", "iat": now.timestamp(), "exp": now + timedelta(minutes=20), "nbf": (now + timedelta(minutes=10)).timestamp()},
            "s" * 40, algorithm="HS256", headers={"kid": auth.JWT_KEY_ID},
        )
        for tok in (tok_bool_nbf, tok_future_nbf):
            with pytest.raises(HTTPException) as exc:
                auth.get_current_user(request=None, token=tok, db=db)
            assert exc.value.status_code == 401
