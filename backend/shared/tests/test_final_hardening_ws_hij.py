"""Focused tests for WS H (scheduler Redis TLS + atomic unlock), WS I (worker config), and WS J (JWT rollover)."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import jwt
import pytest
from fastapi import HTTPException

import shared.auth as auth
from shared.config import ConfigurationError, validate_worker_config
from shared.models.user import User
from vulnerability_service.app.services import scheduler_service


def test_ws_h_scheduler_redis_lock_rejects_insecure_prod_url():
    with patch.dict(
        "os.environ",
        {"ENVIRONMENT": "production", "REDIS_URL": "redis://cache.internal:6379/0"},
        clear=False,
    ):
        # _build_validated_redis_client must fail closed on plaintext non-loopback prod URL
        with pytest.raises(ConfigurationError):
            scheduler_service._build_validated_redis_client("redis://cache.internal:6379/0")
        # _try_acquire_redis_lock safely falls back to DB lease (None) without connecting
        with patch("redis.Redis.from_url") as mock_from_url:
            assert scheduler_service._try_acquire_redis_lock("nvd", "w1", 60) is None
            mock_from_url.assert_not_called()


def test_ws_h_scheduler_release_uses_atomic_lua():
    fake_client = MagicMock()
    with (
        patch.dict("os.environ", {"REDIS_URL": "rediss://:pw@cache.internal:6380/0", "ENVIRONMENT": "production"}, clear=False),
        patch("redis.Redis.from_url", return_value=fake_client),
    ):
        scheduler_service._try_release_redis_lock("nvd", "worker-123")
    fake_client.eval.assert_called_once()
    lua_script, num_keys, key_name, owner = fake_client.eval.call_args.args
    assert "GET" in lua_script and "DEL" in lua_script
    assert num_keys == 1
    assert key_name == "zkp_vuln_sync_lock:nvd"
    assert owner == "worker-123"
    fake_client.delete.assert_not_called()
    fake_client.close.assert_called_once()


def test_ws_i_validate_worker_config_fails_closed_without_requiring_jwt():
    env_ok = {
        "ENVIRONMENT": "production",
        "DB_HOST": "db.internal",
        "DB_PORT": "5432",
        "DB_NAME": "postgres",
        "DB_USER": "zkp_vuln_scheduler_role",
        "DB_PASSWORD": "synthetic-worker-password",
        "DB_SSL_MODE": "require",
        "REDIS_URL": "rediss://:pw@cache.internal:6380/0",
    }
    with patch.dict("os.environ", env_ok, clear=True):
        cfg = validate_worker_config("vulnerability_worker")
        assert cfg.user == "zkp_vuln_scheduler_role"

    env_wrong_role = {**env_ok, "DB_USER": "zkp_sbom_role"}
    with patch.dict("os.environ", env_wrong_role, clear=True):
        with pytest.raises(ConfigurationError, match="least-privilege role"):
            validate_worker_config("vulnerability_worker")

    env_priv_role = {**env_ok, "DB_USER": "postgres"}
    with patch.dict("os.environ", env_priv_role, clear=True):
        with pytest.raises(ConfigurationError, match="Privileged database role"):
            validate_worker_config("zkp_worker")

    env_bad_port = {**env_ok, "DB_PORT": "6543"}
    with patch.dict("os.environ", env_bad_port, clear=True):
        with pytest.raises(ConfigurationError, match="6543"):
            validate_worker_config("vulnerability_worker")


def test_ws_j_jwt_multi_key_rollover_and_unknown_kid_rejection():
    active_secret = "a" * 48
    prev_secret = "b" * 48
    now = datetime.now(timezone.utc)
    user = User(id=uuid.uuid4(), username="alice", role="vendor", is_active=True, updated_at=now - timedelta(hours=1))
    db = MagicMock()
    db.get_bind.return_value.dialect.name = "sqlite"
    db.query.return_value.filter.return_value.first.return_value = user

    with patch.dict(
        "os.environ",
        {
            "JWT_SECRET_KEY": active_secret,
            "JWT_VERIFICATION_KEYS": json.dumps({"prev-hs256": prev_secret}),
            "JWT_REQUIRE_STRICT_CLAIMS": "true",
        },
        clear=False,
    ):
        # Active key token accepted
        active_tok = auth.create_access_token({"sub": "alice", "role": "vendor"})
        assert auth.get_current_user(request=None, token=active_tok, db=db).username == "alice"

        # Previous trusted rollover key token accepted
        prev_tok = jwt.encode(
            {
                "sub": "alice",
                "iss": auth.JWT_ISSUER,
                "aud": auth.JWT_AUDIENCE,
                "jti": "rollover-1",
                "iat": now.timestamp(),
                "exp": now + timedelta(minutes=10),
            },
            prev_secret,
            algorithm="HS256",
            headers={"kid": "prev-hs256"},
        )
        assert auth.get_current_user(request=None, token=prev_tok, db=db).username == "alice"

        # Unknown kid rejected
        unknown_tok = jwt.encode(
            {
                "sub": "alice",
                "iss": auth.JWT_ISSUER,
                "aud": auth.JWT_AUDIENCE,
                "jti": "rollover-2",
                "iat": now.timestamp(),
                "exp": now + timedelta(minutes=10),
            },
            prev_secret,
            algorithm="HS256",
            headers={"kid": "untrusted-kid"},
        )
        with pytest.raises(HTTPException) as exc:
            auth.get_current_user(request=None, token=unknown_tok, db=db)
        assert exc.value.status_code == 401

        # Malformed JWT_VERIFICATION_KEYS fails closed
        with patch.dict("os.environ", {"JWT_VERIFICATION_KEYS": "{bad-json"}, clear=False):
            with pytest.raises(ConfigurationError):
                auth.get_jwt_verification_keys()
