"""
Migration 021 (Phase 3B-C) Authentication & Non-Recursive Users RLS Verification Suite.

Executes against an isolated PostgreSQL 16.15 database migrated through revision 021
using the actual least-privilege non-superuser runtime roles.
"""
from __future__ import annotations

import os
import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from shared.api.auth_routes import router as auth_router
from shared.auth import get_password_hash
from shared.database import get_session, set_session_tenant_user_id


PG_HOST = os.getenv("PHASE3A_TEST_PG_HOST", "127.0.0.1")
PG_PORT = int(os.getenv("PHASE3A_TEST_PG_PORT", "5440"))
PG_DB = os.getenv("PHASE3A_TEST_PG_DB", "zkp_sbom_021_test")
PG_ADMIN_USER = os.getenv("PHASE3A_TEST_PG_ADMIN_USER", "postgres")
PG_ADMIN_PW = os.getenv("PHASE3A_TEST_PG_ADMIN_PW", "testpass")
RUNTIME_PW = "phase3a_runtime_pw"

RUNTIME_ROLES = (
    "zkp_sbom_role",
    "zkp_vuln_role",
    "zkp_policy_role",
    "zkp_zkp_api_role",
    "zkp_zkp_worker_role",
    "zkp_verification_role",
)


def _pg_url(user: str, password: str) -> str:
    return f"postgresql+psycopg2://{user}:{password}@{PG_HOST}:{PG_PORT}/{PG_DB}?sslmode=disable"


@pytest.fixture(scope="module")
def pg_admin_engine():
    engine = create_engine(_pg_url(PG_ADMIN_USER, PG_ADMIN_PW), pool_pre_ping=True)
    with engine.begin() as conn:
        rev = conn.execute(text("SELECT version_num FROM public.alembic_version")).scalar()
        assert rev == "021", f"Expected isolated test DB at rev 021, got {rev}"
        for role in RUNTIME_ROLES:
            conn.execute(text(f"ALTER ROLE {role} WITH PASSWORD '{RUNTIME_PW}'"))
    yield engine
    engine.dispose()


@pytest.fixture(scope="module")
def seeded_users(pg_admin_engine):
    ids = {
        "vendor_a": uuid.uuid4(),
        "vendor_b": uuid.uuid4(),
        "buyer_a": uuid.uuid4(),
        "buyer_b": uuid.uuid4(),
        "admin": uuid.uuid4(),
        "inactive_user": uuid.uuid4(),
    }
    pw_plain = "ValidPass123!"
    pw_hash = get_password_hash(pw_plain)
    suffix = uuid.uuid4().hex[:8]
    usernames = {k: f"m021_{k}_{suffix}" for k in ids}

    with pg_admin_engine.begin() as conn:
        for key, uid in ids.items():
            role = (
                "vendor"
                if key.startswith("vendor")
                else ("admin" if key == "admin" else "buyer")
            )
            is_active = key != "inactive_user"
            conn.execute(
                text(
                    "INSERT INTO public.users (id, username, hashed_password, role, is_active, created_at, updated_at) "
                    "VALUES (:id, :uname, :pw, :role, :active, now(), now())"
                ),
                {
                    "id": str(uid),
                    "uname": usernames[key],
                    "pw": pw_hash,
                    "role": role,
                    "active": is_active,
                },
            )
    return {"ids": ids, "usernames": usernames, "password": pw_plain, "hash": pw_hash}


@pytest.fixture(scope="module")
def auth_client(pg_admin_engine, seeded_users):
    import redis as redis_lib

    r = redis_lib.from_url(os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"))
    for pattern in ("zkp_rl:auth_login:*", "zkp_rl:auth_register:*"):
        keys = r.keys(pattern)
        if keys:
            r.delete(*keys)

    role_engine = create_engine(_pg_url("zkp_verification_role", RUNTIME_PW), pool_pre_ping=True)
    SessionLocal = sessionmaker(bind=role_engine, autocommit=False, autoflush=False)

    app = FastAPI()
    app.include_router(auth_router)

    def _override_session():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_session] = _override_session
    with TestClient(app) as client:
        yield client
    role_engine.dispose()


class TestMigration021AuthenticationNoRecursion:
    def test_active_users_can_authenticate_without_rls_recursion(self, auth_client, seeded_users):
        for key in ("vendor_a", "buyer_a", "admin"):
            resp = auth_client.post(
                "/api/v1/auth/login",
                data={"username": seeded_users["usernames"][key], "password": seeded_users["password"]},
            )
            assert resp.status_code == 200, f"{key} login failed: {resp.status_code} {resp.text}"
            body = resp.json()
            assert "access_token" in body
            assert body["token_type"] == "bearer"
            assert "hashed_password" not in body
            assert seeded_users["hash"] not in resp.text

    def test_unknown_username_and_wrong_password_return_generic_401(self, auth_client, seeded_users):
        r_unknown = auth_client.post(
            "/api/v1/auth/login",
            data={"username": f"nonexistent_{uuid.uuid4().hex[:8]}", "password": "WrongPassword123!"},
        )
        assert r_unknown.status_code == 401
        assert r_unknown.json()["detail"] == "Incorrect username or password"

        r_wrong_pw = auth_client.post(
            "/api/v1/auth/login",
            data={"username": seeded_users["usernames"]["vendor_a"], "password": "WrongPassword123!"},
        )
        assert r_wrong_pw.status_code == 401
        assert r_wrong_pw.json()["detail"] == "Incorrect username or password"

    def test_inactive_user_cannot_authenticate(self, auth_client, seeded_users):
        resp = auth_client.post(
            "/api/v1/auth/login",
            data={
                "username": seeded_users["usernames"]["inactive_user"],
                "password": seeded_users["password"],
            },
        )
        assert resp.status_code == 403
        assert resp.json()["detail"] == "Account is deactivated"

    def test_registration_works_and_new_user_can_login(self, auth_client):
        uname = f"m021_reg_{uuid.uuid4().hex[:8]}"
        pw = "RegPass123!"
        r_reg = auth_client.post("/api/v1/auth/register", data={"username": uname, "password": pw})
        assert r_reg.status_code == 201
        assert "hashed_password" not in r_reg.text

        r_login = auth_client.post("/api/v1/auth/login", data={"username": uname, "password": pw})
        assert r_login.status_code == 200
        assert "access_token" in r_login.json()


class TestMigration021UsersRLSIsolation:
    def _query_visible_user_ids(self, role: str, tenant_uid: uuid.UUID | str | None) -> set[str]:
        eng = create_engine(_pg_url(role, RUNTIME_PW), pool_pre_ping=True)
        SessionLocal = sessionmaker(bind=eng, autocommit=False, autoflush=False)
        db = SessionLocal()
        try:
            if tenant_uid is not None:
                set_session_tenant_user_id(db, tenant_uid)
            rows = db.execute(text("SELECT id::text FROM public.users")).fetchall()
            return {r[0] for r in rows}
        finally:
            db.close()
            eng.dispose()

    def test_vendor_and_buyer_isolation_on_public_users(self, pg_admin_engine, seeded_users):
        ids = seeded_users["ids"]

        vis_va = self._query_visible_user_ids("zkp_sbom_role", ids["vendor_a"])
        assert vis_va == {str(ids["vendor_a"])}
        assert str(ids["vendor_b"]) not in vis_va

        vis_ba = self._query_visible_user_ids("zkp_verification_role", ids["buyer_a"])
        assert vis_ba == {str(ids["buyer_a"])}
        assert str(ids["buyer_b"]) not in vis_ba

    def test_arbitrary_tenant_id_cannot_enumerate_or_escalate(self, pg_admin_engine, seeded_users):
        random_uid = uuid.uuid4()
        vis = self._query_visible_user_ids("zkp_sbom_role", random_uid)
        assert vis == set()

        eng = create_engine(_pg_url("zkp_sbom_role", RUNTIME_PW), pool_pre_ping=True)
        SessionLocal = sessionmaker(bind=eng, autocommit=False, autoflush=False)
        db = SessionLocal()
        try:
            set_session_tenant_user_id(db, random_uid)
            assert db.execute(text("SELECT app_security.is_admin()")).scalar() is False
        finally:
            db.close()
            eng.dispose()

    def test_admin_can_read_all_users_and_sync_trigger_revokes_on_deactivation(self, pg_admin_engine, seeded_users):
        ids = seeded_users["ids"]
        vis_admin = self._query_visible_user_ids("zkp_verification_role", ids["admin"])
        assert len(vis_admin) >= len(ids)
        for uid in ids.values():
            assert str(uid) in vis_admin

        # Deactivate admin -> trigger removes from app_security.active_admins -> is_admin() becomes False
        with pg_admin_engine.begin() as conn:
            conn.execute(
                text("UPDATE public.users SET is_active = false WHERE id = :id"),
                {"id": str(ids["admin"])},
            )
        try:
            vis_deactivated = self._query_visible_user_ids("zkp_verification_role", ids["admin"])
            assert vis_deactivated == {str(ids["admin"])}
        finally:
            with pg_admin_engine.begin() as conn:
                conn.execute(
                    text("UPDATE public.users SET is_active = true WHERE id = :id"),
                    {"id": str(ids["admin"])},
                )

        vis_restored = self._query_visible_user_ids("zkp_verification_role", ids["admin"])
        assert len(vis_restored) >= len(ids)

    def test_runtime_roles_cannot_set_role_zkp_security_owner_or_read_active_admins(self, pg_admin_engine):
        eng = create_engine(_pg_url("zkp_verification_role", RUNTIME_PW), pool_pre_ping=True)
        try:
            with eng.connect() as conn:
                with pytest.raises(Exception):
                    conn.execute(text("SET ROLE zkp_security_owner"))
                conn.rollback()
                with pytest.raises(Exception):
                    conn.execute(text("SELECT * FROM app_security.active_admins"))
                conn.rollback()
        finally:
            eng.dispose()
