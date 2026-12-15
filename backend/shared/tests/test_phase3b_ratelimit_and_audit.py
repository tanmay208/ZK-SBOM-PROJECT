"""
Phase 3B Security & Integration Regression Suite:
  A) Distributed Redis Lua Rate Limiting (real Redis 127.0.0.1:6379)
  B) Durable Append-Only Security Audit Logging (isolated PostgreSQL 16 @ rev 020)
"""
from __future__ import annotations

import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import redis as redis_lib
from fastapi import HTTPException
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import sessionmaker

from shared.audit import AuditEvent, persist_audit_event, sanitize_audit_metadata
from shared.database import clear_session_tenant_user_id, set_session_tenant_user_id
from shared.logging import audit_log, reset_correlation_id, set_correlation_id
from shared.rate_limit import DistributedRateLimiter


REDIS_URL = os.getenv("PHASE3B_TEST_REDIS_URL", "redis://127.0.0.1:6379/0")
PG_HOST = os.getenv("PHASE3B_TEST_PG_HOST", "127.0.0.1")
PG_PORT = int(os.getenv("PHASE3B_TEST_PG_PORT", "5439"))
PG_DB = os.getenv("PHASE3B_TEST_PG_DB", "zkp_sbom_phase3b_test")
PG_ADMIN_USER = os.getenv("PHASE3B_TEST_PG_ADMIN_USER", "postgres")
PG_ADMIN_PW = os.getenv("PHASE3B_TEST_PG_ADMIN_PW", "phase3a_test_pw")
RUNTIME_PW = "phase3a_runtime_pw"

RUNTIME_ROLES = (
    "zkp_sbom_role",
    "zkp_vuln_role",
    "zkp_policy_role",
    "zkp_zkp_api_role",
    "zkp_zkp_worker_role",
    "zkp_verification_role",
)


def _mock_request(ip: str = "203.0.113.10", headers: dict | None = None):
    req = MagicMock()
    req.client = SimpleNamespace(host=ip)
    req.headers = headers or {}
    return req


@pytest.fixture(scope="module")
def real_redis():
    client = redis_lib.Redis.from_url(REDIS_URL, decode_responses=True, socket_timeout=2.0)
    assert client.ping() is True
    prefix = f"zkp_rl_test_{uuid.uuid4().hex[:8]}"
    yield client, prefix
    for k in client.scan_iter(match=f"{prefix}:*", count=500):
        client.delete(k)


@pytest.fixture(scope="module")
def pg_admin_engine():
    engine = create_engine(f"postgresql+psycopg2://{PG_ADMIN_USER}:{PG_ADMIN_PW}@{PG_HOST}:{PG_PORT}/{PG_DB}?sslmode=disable")
    with engine.begin() as conn:
        rev = conn.execute(text("SELECT version_num FROM public.alembic_version")).scalar()
        assert rev in ("020", "021"), f"Expected isolated test DB at rev 020/021, got {rev}"
        for role in RUNTIME_ROLES:
            conn.execute(text(f"ALTER ROLE {role} WITH PASSWORD '{RUNTIME_PW}'"))
    yield engine
    engine.dispose()


@pytest.fixture(scope="module")
def audit_tenants(pg_admin_engine):
    ids = {
        "vendor_a": uuid.uuid4(),
        "vendor_b": uuid.uuid4(),
        "admin": uuid.uuid4(),
    }
    with pg_admin_engine.begin() as conn:
        for key, role in (("vendor_a", "vendor"), ("vendor_b", "vendor"), ("admin", "admin")):
            conn.execute(
                text(
                    "INSERT INTO public.users (id, username, hashed_password, role, is_active) "
                    "VALUES (:id, :u, 'hash', :r, true)"
                ),
                {"id": ids[key], "u": f"p3b_{key}_{ids[key].hex[:6]}", "r": role},
            )
    return ids


# ==============================================================================
# PHASE 3B-A: DISTRIBUTED RATE LIMITING (REAL REDIS)
# ==============================================================================


class TestDistributedRateLimitingRealRedis:
    def test_atomic_concurrent_requests_across_shared_redis(self, real_redis):
        client, prefix = real_redis
        limiter_a = DistributedRateLimiter(5, 30, scope="conc", redis_client=client, key_prefix=prefix)
        limiter_b = DistributedRateLimiter(5, 30, scope="conc", redis_client=client, key_prefix=prefix)
        req = _mock_request(ip="198.51.100.44")

        def _hit(i: int) -> int:
            lim = limiter_a if i % 2 == 0 else limiter_b
            try:
                lim.check(req)
                return 200
            except HTTPException as exc:
                assert exc.status_code == 429
                assert int(exc.headers["Retry-After"]) >= 1
                return 429

        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(_hit, range(20)))

        assert results.count(200) == 5
        assert results.count(429) == 15

    def test_user_and_ip_isolation_and_privacy_preserving_keys(self, real_redis):
        client, prefix = real_redis
        limiter = DistributedRateLimiter(2, 30, scope="iso", redis_client=client, key_prefix=prefix)
        secret_user = "alice.secret@example.com"
        req = _mock_request(ip="198.51.100.55")

        limiter.check(req, user_id="tenant-a", account_identifier=secret_user)
        limiter.check(req, user_id="tenant-a", account_identifier=secret_user)
        with pytest.raises(HTTPException) as exc:
            limiter.check(req, user_id="tenant-a")
        assert exc.value.status_code == 429

        # Tenant B on same IP is unaffected
        limiter.check(req, user_id="tenant-b")

        # Raw identifiers must NOT appear in Redis keys
        keys = list(client.scan_iter(match=f"{prefix}:*", count=200))
        assert len(keys) >= 2
        for k in keys:
            assert "tenant-a" not in k
            assert secret_user not in k
            assert "zkp:proof_jobs" not in k
            assert client.ttl(k) > 0

    def test_spoofed_forwarded_header_rejected_and_trusted_proxy_honored(self, real_redis, monkeypatch):
        client, prefix = real_redis
        limiter = DistributedRateLimiter(1, 30, scope="proxy", redis_client=client, key_prefix=prefix)

        monkeypatch.delenv("TRUSTED_PROXIES", raising=False)
        spoofed = _mock_request(ip="203.0.113.99", headers={"X-Forwarded-For": "1.2.3.4"})
        assert limiter.get_client_identifier(spoofed) == "ip:203.0.113.99"

        monkeypatch.setenv("TRUSTED_PROXIES", "172.18.0.5")
        proxied = _mock_request(ip="172.18.0.5", headers={"X-Forwarded-For": "198.51.100.77, 172.18.0.5"})
        assert limiter.get_client_identifier(proxied) == "ip:198.51.100.77"

    def test_window_expiration_and_reset_recovery(self, real_redis):
        client, prefix = real_redis
        limiter = DistributedRateLimiter(1, 1, scope="ttl", redis_client=client, key_prefix=prefix)
        req = _mock_request(ip="198.51.100.88")

        limiter.check(req)
        with pytest.raises(HTTPException):
            limiter.check(req)

        time.sleep(1.15)
        limiter.check(req)

        with pytest.raises(HTTPException):
            limiter.check(req)
        limiter.reset("ip:198.51.100.88")
        limiter.check(req)

    def test_redis_outage_fail_closed_vs_explicit_fail_open(self):
        broken_client = redis_lib.Redis.from_url("redis://127.0.0.1:6399/0", socket_connect_timeout=0.2, socket_timeout=0.2)
        req = _mock_request(ip="198.51.100.90")

        strict = DistributedRateLimiter(5, 60, scope="auth_login", fail_closed=True, redis_client=broken_client)
        with pytest.raises(HTTPException) as exc:
            strict.check(req)
        assert exc.value.status_code == 503

        readonly = DistributedRateLimiter(5, 60, scope="public_cert", fail_closed=False, redis_client=broken_client)
        readonly.check(req)  # Explicitly allows low-risk read-only traffic


# ==============================================================================
# PHASE 3B-B: DURABLE APPEND-ONLY AUDIT LOGGING (POSTGRESQL 16 @ REV 020)
# ==============================================================================


class TestDurableAuditLoggingPostgreSQL:
    def test_rls_and_append_only_immutability_enforced(self, pg_admin_engine, audit_tenants):
        eng_sbom = create_engine(
            f"postgresql+psycopg2://zkp_sbom_role:{RUNTIME_PW}@{PG_HOST}:{PG_PORT}/{PG_DB}?sslmode=disable"
        )
        Session = sessionmaker(bind=eng_sbom)
        try:
            corr = f"corr-{uuid.uuid4().hex[:8]}"
            tok = set_correlation_id(corr)
            try:
                with Session() as s:
                    set_session_tenant_user_id(s, audit_tenants["vendor_a"])
                    ev_a = persist_audit_event(
                        s,
                        service_name="sbom_service",
                        action="sbom_uploaded",
                        detail="Uploaded SBOM with pkg:npm/secret-pkg@1.0.0 and Bearer eyJabc.def.ghi",
                        actor_id=audit_tenants["vendor_a"],
                        tenant_id=audit_tenants["vendor_a"],
                        resource_type="sbom_upload",
                        resource_id="sbom-1",
                        outcome="success",
                        extra={"filename": "bom.json", "password": "leaked", "raw_content": "secret"},
                        transactional=True,
                    )
                    s.commit()
            finally:
                reset_correlation_id(tok)

            # Vendor A sees own event and redaction applied
            with Session() as s:
                set_session_tenant_user_id(s, audit_tenants["vendor_a"])
                row = s.execute(
                    text("SELECT detail, metadata_json, correlation_id FROM public.audit_events WHERE id = :id"),
                    {"id": ev_a},
                ).mappings().first()
                assert row is not None
                assert "pkg:npm/" not in row["detail"]
                assert "eyJabc" not in row["detail"]
                assert "[REDACTED]" in row["detail"]
                assert row["metadata_json"].get("password") == "[REDACTED]"
                assert row["metadata_json"].get("raw_content") == "[REDACTED]"
                assert row["metadata_json"].get("filename") == "bom.json"
                assert row["correlation_id"] == corr

            # Vendor B CANNOT see Vendor A's audit event under RLS
            with Session() as s:
                set_session_tenant_user_id(s, audit_tenants["vendor_b"])
                assert s.execute(text("SELECT count(*) FROM public.audit_events WHERE id = :id"), {"id": ev_a}).scalar() == 0

            # Admin CAN see Vendor A's audit event
            with Session() as s:
                set_session_tenant_user_id(s, audit_tenants["admin"])
                assert s.execute(text("SELECT count(*) FROM public.audit_events WHERE id = :id"), {"id": ev_a}).scalar() == 1

            # Missing context sees 0 rows
            with Session() as s:
                assert s.execute(text("SELECT count(*) FROM public.audit_events WHERE id = :id"), {"id": ev_a}).scalar() == 0

            # Append-only: runtime role cannot UPDATE or DELETE
            with Session() as s:
                set_session_tenant_user_id(s, audit_tenants["admin"])
                for stmt in (
                    "UPDATE public.audit_events SET outcome = 'failure' WHERE id = :id",
                    "DELETE FROM public.audit_events WHERE id = :id",
                ):
                    with pytest.raises((ProgrammingError, DBAPIError)):
                        s.execute(text(stmt), {"id": ev_a})
                    s.rollback()

            # Append-only: even postgres superuser is blocked by trg_audit_events_immutable
            with pg_admin_engine.connect() as conn:
                with pytest.raises(DBAPIError):
                    conn.execute(text("DELETE FROM public.audit_events WHERE id = :id"), {"id": ev_a})
                conn.rollback()
        finally:
            eng_sbom.dispose()

    def test_transactional_rollback_and_system_audit_event_durability(self, pg_admin_engine, audit_tenants):
        eng_verif = create_engine(
            f"postgresql+psycopg2://zkp_verification_role:{RUNTIME_PW}@{PG_HOST}:{PG_PORT}/{PG_DB}?sslmode=disable"
        )
        Session = sessionmaker(bind=eng_verif)
        try:
            # 1. Transactional event rolls back with business transaction
            with Session() as s:
                set_session_tenant_user_id(s, audit_tenants["vendor_a"])
                ev_rb = persist_audit_event(
                    s,
                    service_name="verification_service",
                    action="certificate_revocation",
                    actor_id=audit_tenants["vendor_a"],
                    tenant_id=audit_tenants["vendor_a"],
                    outcome="success",
                    transactional=True,
                )
                s.rollback()

            with pg_admin_engine.connect() as conn:
                assert conn.execute(text("SELECT count(*) FROM public.audit_events WHERE id = :id"), {"id": ev_rb}).scalar() == 0

            # 2. Out-of-band system event (auth denial without tenant context) persists durably
            with Session() as s:
                ev_sys = persist_audit_event(
                    s,
                    service_name="auth_service",
                    action="login_failed",
                    detail="Invalid password",
                    actor_id=audit_tenants["vendor_a"],
                    tenant_id=audit_tenants["vendor_a"],
                    outcome="denied",
                    source_ip="198.51.100.12",
                    transactional=False,
                    raise_on_error=True,
                )
                assert ev_sys is not None

            with pg_admin_engine.connect() as conn:
                assert conn.execute(text("SELECT count(*) FROM public.audit_events WHERE id = :id"), {"id": ev_sys}).scalar() == 1
        finally:
            eng_verif.dispose()

    def test_concurrent_worker_audit_insertion(self):
        eng_worker = create_engine(
            f"postgresql+psycopg2://zkp_zkp_worker_role:{RUNTIME_PW}@{PG_HOST}:{PG_PORT}/{PG_DB}?sslmode=disable"
        )
        try:
            def _emit(i: int):
                with eng_worker.begin() as conn:
                    uid = uuid.uuid4()
                    return conn.execute(
                        text(
                            "SELECT app_security.record_system_audit_event("
                            ":id, :u, :u, 'zkp_worker', 'proof_job_completed', 'proof_job', :rid, 'success', :corr, NULL, 'ok', '{}'::jsonb)"
                        ),
                        {"id": uuid.uuid4(), "u": uid, "rid": f"job-{i}", "corr": f"job:job-{i}"},
                    ).scalar()

            with ThreadPoolExecutor(max_workers=6) as pool:
                ids = list(pool.map(_emit, range(12)))
            assert len(ids) == 12
        finally:
            eng_worker.dispose()

    def test_persistence_failure_surfaces_when_raise_on_error(self):
        broken_engine = create_engine("postgresql+psycopg2://invalid:invalid@127.0.0.1:6399/none?sslmode=disable")
        mock_db = MagicMock()
        mock_db.get_bind.return_value = broken_engine
        with pytest.raises(Exception):
            persist_audit_event(
                mock_db,
                service_name="auth_service",
                action="login_failed",
                outcome="denied",
                transactional=False,
                raise_on_error=True,
            )
        broken_engine.dispose()


class TestGeneralAuthenticatedRateLimitingGapB:
    def test_authenticated_rate_limit_shared_across_instances_and_no_double_counting(self, real_redis, monkeypatch):
        from fastapi import Depends, FastAPI
        from fastapi.testclient import TestClient
        from shared.auth import create_access_token, get_current_user
        from shared.database import get_session
        from shared.models.user import User
        from shared import security as shared_security

        client, prefix = real_redis
        monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-key-at-least-32-chars-long")
        monkeypatch.setenv("REDIS_URL", REDIS_URL)
        monkeypatch.setenv("RATE_LIMIT_API_AUTH_MAX", "3")
        monkeypatch.setenv("RATE_LIMIT_API_AUTH_WINDOW", "30")

        # Point api_authenticated_rate_limiter at our isolated test prefix
        monkeypatch.setattr(shared_security.api_authenticated_rate_limiter, "_injected_redis", client)
        monkeypatch.setattr(shared_security.api_authenticated_rate_limiter, "_key_prefix", prefix)

        uid_a = uuid.uuid4()
        uid_b = uuid.uuid4()
        user_a = User(id=uid_a, username="gapb_a", hashed_password="x", role="vendor", is_active=True)
        user_b = User(id=uid_b, username="gapb_b", hashed_password="x", role="vendor", is_active=True)

        def _make_app(user_map):
            app = FastAPI()

            def _fake_db():
                db = MagicMock()
                db.get_bind.return_value.dialect.name = "sqlite"
                def _query(model):
                    q = MagicMock()
                    def _filter(*args, **kwargs):
                        res = MagicMock()
                        # Return based on token sub stored on app state
                        res.first.return_value = user_map.get(app.state.last_sub)
                        return res
                    q.filter.side_effect = _filter
                    return q
                db.query.side_effect = _query
                return db

            app.dependency_overrides[get_session] = _fake_db

            @app.get("/api/v1/policy")
            def read_policy(u: User = Depends(get_current_user)):
                return {"user": str(u.id)}

            @app.post("/api/v1/zkp/generate")
            def zkp_gen(u: User = Depends(get_current_user)):
                return {"ok": True}

            return app

        umap = {"gapb_a": user_a, "gapb_b": user_b}
        app1 = _make_app(umap)
        app2 = _make_app(umap)
        tc1 = TestClient(app1)
        tc2 = TestClient(app2)

        tok_a = create_access_token({"sub": "gapb_a", "role": "vendor"})
        tok_b = create_access_token({"sub": "gapb_b", "role": "vendor"})

        # 3 requests across 2 separate app instances consume User A's quota (3/3)
        app1.state.last_sub = "gapb_a"
        assert tc1.get("/api/v1/policy", headers={"Authorization": f"Bearer {tok_a}"}).status_code == 200
        app2.state.last_sub = "gapb_a"
        assert tc2.get("/api/v1/policy", headers={"Authorization": f"Bearer {tok_a}"}).status_code == 200
        assert tc2.get("/api/v1/policy", headers={"Authorization": f"Bearer {tok_a}"}).status_code == 200

        # 4th request from User A hits HTTP 429 with Retry-After
        r4 = tc1.get("/api/v1/policy", headers={"Authorization": f"Bearer {tok_a}"})
        assert r4.status_code == 429
        assert int(r4.headers["Retry-After"]) >= 1

        # User B's quota is completely independent
        app1.state.last_sub = "gapb_b"
        assert tc1.get("/api/v1/policy", headers={"Authorization": f"Bearer {tok_b}"}).status_code == 200

        # Stricter route (/api/v1/zkp/generate) is NOT blocked/double-counted by api_authenticated_rate_limiter
        app1.state.last_sub = "gapb_a"
        assert tc1.post("/api/v1/zkp/generate", headers={"Authorization": f"Bearer {tok_a}"}).status_code == 200
