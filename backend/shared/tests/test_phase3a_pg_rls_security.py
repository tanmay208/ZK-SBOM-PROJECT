"""
Phase 3A PostgreSQL 16 Row-Level Security & Tenant Isolation Regression Suite.

Executes against an isolated PostgreSQL 16 database migrated through revision 019
using the actual least-privilege non-superuser runtime roles (NOT postgres).
"""
from __future__ import annotations

import os
import uuid
from unittest.mock import MagicMock

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import sessionmaker

from shared.database import (
    clear_session_tenant_user_id,
    set_session_tenant_user_id,
)
from zkp_service.app.core.queue import QueuedProofTask
from zkp_service.app.repositories.zkp_repository import ZKPRepository
from zkp_service.app.services.prover_service import ProverService
from zkp_service.app.worker import process_queued_task
from verification_service.app.services.verification_service import VerificationService


PG_HOST = os.getenv("PHASE3A_TEST_PG_HOST", "127.0.0.1")
PG_PORT = int(os.getenv("PHASE3A_TEST_PG_PORT", "5439"))
PG_DB = os.getenv("PHASE3A_TEST_PG_DB", "zkp_sbom_phase3a_test")
PG_ADMIN_USER = os.getenv("PHASE3A_TEST_PG_ADMIN_USER", "postgres")
PG_ADMIN_PW = os.getenv("PHASE3A_TEST_PG_ADMIN_PW", "phase3a_test_pw")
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


def _make_role_engine(role: str, pool_size: int = 2, max_overflow: int = 0):
    return create_engine(
        _pg_url(role, RUNTIME_PW),
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_pre_ping=True,
    )


@pytest.fixture(scope="module")
def pg_admin_engine():
    engine = create_engine(_pg_url(PG_ADMIN_USER, PG_ADMIN_PW))
    with engine.begin() as conn:
        rev = conn.execute(text("SELECT version_num FROM public.alembic_version")).scalar()
        assert rev in ("019", "020", "021"), f"Expected isolated test DB at rev 019/020/021, got {rev}"
        for role in RUNTIME_ROLES:
            conn.execute(text(f"ALTER ROLE {role} WITH PASSWORD '{RUNTIME_PW}'"))
    yield engine
    engine.dispose()


@pytest.fixture(scope="module")
def seeded_tenants(pg_admin_engine):
    """Seed Vendor A, Buyer A, Vendor B, Buyer B, Admin, and tenant-owned fixtures."""
    ids = {
        "vendor_a": uuid.uuid4(),
        "buyer_a": uuid.uuid4(),
        "vendor_b": uuid.uuid4(),
        "buyer_b": uuid.uuid4(),
        "admin": uuid.uuid4(),
        "app_a": uuid.uuid4(),
        "app_b": uuid.uuid4(),
        "sbom_a": uuid.uuid4(),
        "sbom_b": uuid.uuid4(),
        "comp_a": uuid.uuid4(),
        "comp_b": uuid.uuid4(),
        "snap_1": uuid.uuid4(),
        "policy_1": uuid.uuid4(),
        "job_a": uuid.uuid4(),
        "job_b": uuid.uuid4(),
        "share_a_to_buyer_a": uuid.uuid4(),
        "share_b_to_buyer_b": uuid.uuid4(),
        "vreq_a": uuid.uuid4(),
        "vreq_b": uuid.uuid4(),
        "cert_a": uuid.uuid4(),
        "cert_b": uuid.uuid4(),
        "scan_a": uuid.uuid4(),
        "scan_b": uuid.uuid4(),
    }

    with pg_admin_engine.begin() as conn:
        for key, uname, role in (
            ("vendor_a", f"va_{ids['vendor_a'].hex[:8]}", "vendor"),
            ("buyer_a", f"ba_{ids['buyer_a'].hex[:8]}", "buyer"),
            ("vendor_b", f"vb_{ids['vendor_b'].hex[:8]}", "vendor"),
            ("buyer_b", f"bb_{ids['buyer_b'].hex[:8]}", "buyer"),
            ("admin", f"adm_{ids['admin'].hex[:8]}", "admin"),
        ):
            conn.execute(
                text(
                    "INSERT INTO public.users (id, username, hashed_password, role, is_active) "
                    "VALUES (:id, :u, 'hash', :r, true)"
                ),
                {"id": ids[key], "u": uname, "r": role},
            )

        conn.execute(
            text(
                "INSERT INTO sbom.applications (id, name, vendor, user_id, is_active) "
                "VALUES (:id, 'AppA', 'VendorA', :uid, true)"
            ),
            {"id": ids["app_a"], "uid": ids["vendor_a"]},
        )
        conn.execute(
            text(
                "INSERT INTO sbom.applications (id, name, vendor, user_id, is_active) "
                "VALUES (:id, 'AppB', 'VendorB', :uid, true)"
            ),
            {"id": ids["app_b"], "uid": ids["vendor_b"]},
        )

        conn.execute(
            text(
                "INSERT INTO sbom.sbom_uploads (id, application_id, user_id, filename, status) "
                "VALUES (:id, :aid, :uid, 'a.json', 'hashed')"
            ),
            {"id": ids["sbom_a"], "aid": ids["app_a"], "uid": ids["vendor_a"]},
        )
        conn.execute(
            text(
                "INSERT INTO sbom.sbom_uploads (id, application_id, user_id, filename, status) "
                "VALUES (:id, :aid, :uid, 'b.json', 'hashed')"
            ),
            {"id": ids["sbom_b"], "aid": ids["app_b"], "uid": ids["vendor_b"]},
        )

        conn.execute(
            text(
                "INSERT INTO sbom.components (id, sbom_upload_id, name, version, position) "
                "VALUES (:id, :sid, 'pkg-a', '1.0.0', 0)"
            ),
            {"id": ids["comp_a"], "sid": ids["sbom_a"]},
        )
        conn.execute(
            text(
                "INSERT INTO sbom.components (id, sbom_upload_id, name, version, position) "
                "VALUES (:id, :sid, 'pkg-b', '2.0.0', 0)"
            ),
            {"id": ids["comp_b"], "sid": ids["sbom_b"]},
        )

        conn.execute(
            text(
                "INSERT INTO vulnerability.vulnerability_snapshots (id, snapshot_label, record_count, status) "
                "VALUES (:id, :sname, 0, 'frozen')"
            ),
            {"id": ids["snap_1"], "sname": f"snap_{ids['snap_1'].hex[:8]}"},
        )
        conn.execute(
            text(
                "INSERT INTO policy.security_policies (id, name, max_allowed_cvss, max_allowed_cvss_int, is_active) "
                "VALUES (:id, :pname, 7.0, 70, 1)"
            ),
            {"id": ids["policy_1"], "pname": f"pol_{ids['policy_1'].hex[:8]}"},
        )

        for jkey, skey, ukey in (("job_a", "sbom_a", "vendor_a"), ("job_b", "sbom_b", "vendor_b")):
            conn.execute(
                text(
                    "INSERT INTO zkp.proof_jobs (id, sbom_upload_id, snapshot_id, policy_id, user_id, status) "
                    "VALUES (:id, :sid, :snap, :pol, :uid, 'pending')"
                ),
                {
                    "id": ids[jkey],
                    "sid": ids[skey],
                    "snap": ids["snap_1"],
                    "pol": ids["policy_1"],
                    "uid": ids[ukey],
                },
            )

        conn.execute(
            text(
                "INSERT INTO verification.proof_shares "
                "(id, proof_job_id, vendor_id, share_token, recipient_role, recipient_user_id, is_revoked) "
                "VALUES (:id, :jid, :vid, :tok, 'buyer', :rid, false)"
            ),
            {
                "id": ids["share_a_to_buyer_a"],
                "jid": ids["job_a"],
                "vid": ids["vendor_a"],
                "tok": f"tok_a_{ids['share_a_to_buyer_a'].hex[:8]}",
                "rid": ids["buyer_a"],
            },
        )
        conn.execute(
            text(
                "INSERT INTO verification.proof_shares "
                "(id, proof_job_id, vendor_id, share_token, recipient_role, recipient_user_id, is_revoked) "
                "VALUES (:id, :jid, :vid, :tok, 'buyer', :rid, false)"
            ),
            {
                "id": ids["share_b_to_buyer_b"],
                "jid": ids["job_b"],
                "vid": ids["vendor_b"],
                "tok": f"tok_b_{ids['share_b_to_buyer_b'].hex[:8]}",
                "rid": ids["buyer_b"],
            },
        )

        # Buyer A verified Vendor A's proof job -> cert_a
        conn.execute(
            text(
                "INSERT INTO verification.verification_requests "
                "(id, proof_job_id, user_id, sbom_root, vulnerability_db_root, policy_hash, result) "
                "VALUES (:id, :jid, :uid, '0x1', '0x2', '0x3', 'verified')"
            ),
            {"id": ids["vreq_a"], "jid": ids["job_a"], "uid": ids["buyer_a"]},
        )
        conn.execute(
            text(
                "INSERT INTO verification.verification_requests "
                "(id, proof_job_id, user_id, sbom_root, vulnerability_db_root, policy_hash, result) "
                "VALUES (:id, :jid, :uid, '0x1', '0x2', '0x3', 'verified')"
            ),
            {"id": ids["vreq_b"], "jid": ids["job_b"], "uid": ids["buyer_b"]},
        )
        conn.execute(
            text(
                "INSERT INTO verification.verification_certificates "
                "(id, verification_request_id, certificate_data, sbom_root, vulnerability_db_root, policy_hash, is_revoked) "
                "VALUES (:id, :rid, 'jwt_a', '0x1', '0x2', '0x3', false)"
            ),
            {"id": ids["cert_a"], "rid": ids["vreq_a"]},
        )
        conn.execute(
            text(
                "INSERT INTO verification.verification_certificates "
                "(id, verification_request_id, certificate_data, sbom_root, vulnerability_db_root, policy_hash, is_revoked) "
                "VALUES (:id, :rid, 'jwt_b', '0x1', '0x2', '0x3', false)"
            ),
            {"id": ids["cert_b"], "rid": ids["vreq_b"]},
        )

        conn.execute(
            text(
                "INSERT INTO vulnerability.scan_results (id, sbom_upload_id, cve_id, component_name) "
                "VALUES (:id, :sid, 'CVE-2026-0001', 'pkg-a')"
            ),
            {"id": ids["scan_a"], "sid": ids["sbom_a"]},
        )
        conn.execute(
            text(
                "INSERT INTO vulnerability.scan_results (id, sbom_upload_id, cve_id, component_name) "
                "VALUES (:id, :sid, 'CVE-2026-0002', 'pkg-b')"
            ),
            {"id": ids["scan_b"], "sid": ids["sbom_b"]},
        )

    return ids


# ==============================================================================
# GROUP A & B: Cross-Tenant Isolation and Fail-Closed RLS Enforcement
# ==============================================================================


class TestCrossTenantAndRLSEnforcement:
    def test_force_rls_enabled_on_all_15_protected_tables(self, pg_admin_engine):
        with pg_admin_engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT n.nspname, c.relname, c.relrowsecurity, c.relforcerowsecurity "
                    "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE c.relkind = 'r' AND n.nspname IN ('public','sbom','vulnerability','policy','zkp','verification') "
                    "AND c.relname != 'alembic_version' ORDER BY 1, 2"
                )
            ).all()
        assert len(rows) in (15, 16)
        for nsp, rel, rls, force_rls in rows:
            assert rls is True, f"RLS not enabled on {nsp}.{rel}"
            assert force_rls is True, f"FORCE RLS not enabled on {nsp}.{rel}"

    def test_tenant_a_cannot_read_modify_or_delete_tenant_b_sboms_or_apps(self, seeded_tenants):
        eng = _make_role_engine("zkp_sbom_role")
        Session = sessionmaker(bind=eng)
        try:
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                sboms = [r[0] for r in s.execute(text("SELECT id FROM sbom.sbom_uploads")).all()]
                assert seeded_tenants["sbom_a"] in sboms
                assert seeded_tenants["sbom_b"] not in sboms

                apps = [r[0] for r in s.execute(text("SELECT id FROM sbom.applications")).all()]
                assert seeded_tenants["app_a"] in apps
                assert seeded_tenants["app_b"] not in apps

                comps = [r[0] for r in s.execute(text("SELECT id FROM sbom.components")).all()]
                assert seeded_tenants["comp_a"] in comps
                assert seeded_tenants["comp_b"] not in comps

                # Cross-tenant UPDATE affects 0 rows
                res_upd = s.execute(
                    text("UPDATE sbom.sbom_uploads SET filename = 'hacked.json' WHERE id = :id"),
                    {"id": seeded_tenants["sbom_b"]},
                )
                assert res_upd.rowcount == 0

                # Cross-tenant DELETE affects 0 rows
                res_del = s.execute(
                    text("DELETE FROM sbom.sbom_uploads WHERE id = :id"),
                    {"id": seeded_tenants["sbom_b"]},
                )
                assert res_del.rowcount == 0
                s.rollback()
        finally:
            eng.dispose()

    def test_cross_tenant_insert_and_ownership_reassignment_fail(self, seeded_tenants):
        eng = _make_role_engine("zkp_sbom_role")
        Session = sessionmaker(bind=eng)
        try:
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                # Cannot INSERT SBOM with Tenant B's user_id
                with pytest.raises(DBAPIError):
                    s.execute(
                        text(
                            "INSERT INTO sbom.sbom_uploads (id, application_id, user_id, filename, status) "
                            "VALUES (:id, :aid, :uid, 'bad.json', 'pending')"
                        ),
                        {
                            "id": uuid.uuid4(),
                            "aid": seeded_tenants["app_a"],
                            "uid": seeded_tenants["vendor_b"],
                        },
                    )
                s.rollback()

            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                # Cannot attach SBOM to Tenant B's Application
                with pytest.raises(DBAPIError):
                    s.execute(
                        text(
                            "INSERT INTO sbom.sbom_uploads (id, application_id, user_id, filename, status) "
                            "VALUES (:id, :aid, :uid, 'bad2.json', 'pending')"
                        ),
                        {
                            "id": uuid.uuid4(),
                            "aid": seeded_tenants["app_b"],
                            "uid": seeded_tenants["vendor_a"],
                        },
                    )
                s.rollback()

            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                # WITH CHECK prevents reassigning own SBOM to Tenant B
                with pytest.raises(DBAPIError):
                    s.execute(
                        text("UPDATE sbom.sbom_uploads SET user_id = :new_uid WHERE id = :id"),
                        {"new_uid": seeded_tenants["vendor_b"], "id": seeded_tenants["sbom_a"]},
                    )
                s.rollback()
        finally:
            eng.dispose()

    def test_missing_malformed_and_unknown_context_deny_access(self, seeded_tenants):
        eng = _make_role_engine("zkp_sbom_role")
        try:
            with eng.connect() as conn:
                # 1. No context
                assert conn.execute(text("SELECT count(*) FROM sbom.sbom_uploads")).scalar() == 0
                assert conn.execute(text("SELECT count(*) FROM sbom.applications")).scalar() == 0

                # 2. Malformed context
                conn.execute(text("SELECT set_config('app.current_user_id', 'not-a-uuid', true)"))
                assert conn.execute(text("SELECT app_security.current_user_id()")).scalar() is None
                assert conn.execute(text("SELECT count(*) FROM sbom.sbom_uploads")).scalar() == 0

                # 3. Unknown UUID
                conn.execute(text("SELECT set_config('app.current_user_id', :u, true)"), {"u": str(uuid.uuid4())})
                assert conn.execute(text("SELECT count(*) FROM sbom.sbom_uploads")).scalar() == 0
                conn.rollback()
        finally:
            eng.dispose()

    def test_tenant_isolation_across_jobs_certs_shares_and_scans(self, seeded_tenants):
        eng_zkp = _make_role_engine("zkp_zkp_api_role")
        eng_verif = _make_role_engine("zkp_verification_role")
        eng_vuln = _make_role_engine("zkp_vuln_role")
        try:
            with sessionmaker(bind=eng_zkp)() as s:
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                jobs = [r[0] for r in s.execute(text("SELECT id FROM zkp.proof_jobs")).all()]
                assert seeded_tenants["job_a"] in jobs
                assert seeded_tenants["job_b"] not in jobs

            with sessionmaker(bind=eng_verif)() as s:
                set_session_tenant_user_id(s, seeded_tenants["buyer_a"])
                certs = [r[0] for r in s.execute(text("SELECT id FROM verification.verification_certificates")).all()]
                assert seeded_tenants["cert_a"] in certs
                assert seeded_tenants["cert_b"] not in certs

                shares = [r[0] for r in s.execute(text("SELECT id FROM verification.proof_shares")).all()]
                assert seeded_tenants["share_a_to_buyer_a"] in shares
                assert seeded_tenants["share_b_to_buyer_b"] not in shares

            with sessionmaker(bind=eng_vuln)() as s:
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                scans = [r[0] for r in s.execute(text("SELECT id FROM vulnerability.scan_results")).all()]
                assert seeded_tenants["scan_a"] in scans
                assert seeded_tenants["scan_b"] not in scans
        finally:
            eng_zkp.dispose()
            eng_verif.dispose()
            eng_vuln.dispose()


# ==============================================================================
# GROUP C: Connection-Pool Security (pool_size=1)
# ==============================================================================


class TestConnectionPoolIsolation:
    def test_pool_size_1_no_context_leak_after_commit_rollback_and_savepoint(self, seeded_tenants):
        eng = _make_role_engine("zkp_sbom_role", pool_size=1, max_overflow=0)
        Session = sessionmaker(bind=eng)
        try:
            # Request A sets Tenant A context, queries, and commits
            with Session() as s_a:
                set_session_tenant_user_id(s_a, seeded_tenants["vendor_a"])
                raw_a = id(s_a.connection().connection.dbapi_connection)
                assert s_a.execute(text("SELECT count(*) FROM sbom.sbom_uploads")).scalar() == 1
                s_a.commit()
                clear_session_tenant_user_id(s_a)

            # Request B reuses the exact same DBAPI connection with NO tenant context
            with Session() as s_b:
                raw_b = id(s_b.connection().connection.dbapi_connection)
                assert raw_a == raw_b
                assert s_b.execute(text("SELECT app_security.current_user_id()")).scalar() is None
                assert s_b.execute(text("SELECT count(*) FROM sbom.sbom_uploads")).scalar() == 0
                s_b.rollback()

            # Nested SAVEPOINT preserves outer tenant context cleanly and clears on rollback
            with Session() as s_c:
                set_session_tenant_user_id(s_c, seeded_tenants["vendor_a"])
                with s_c.begin_nested():
                    assert s_c.execute(text("SELECT count(*) FROM sbom.sbom_uploads")).scalar() == 1
                assert s_c.execute(text("SELECT count(*) FROM sbom.sbom_uploads")).scalar() == 1
                s_c.rollback()
                # After rollback, new transaction with cleared context sees 0
                clear_session_tenant_user_id(s_c)
                assert s_c.execute(text("SELECT count(*) FROM sbom.sbom_uploads")).scalar() == 0
        finally:
            eng.dispose()


# ==============================================================================
# GROUP D: Worker & Repository Isolation
# ==============================================================================


class TestWorkerAndRepositoryIsolation:
    def test_worker_rejects_tampered_queue_user_id_before_proving(self, seeded_tenants):
        eng = _make_role_engine("zkp_zkp_worker_role")
        Session = sessionmaker(bind=eng)
        prover_called = False

        def _fake_prover_factory(_db):
            nonlocal prover_called
            prover_called = True
            return MagicMock()

        fake_queue = MagicMock()
        task = QueuedProofTask(
            job_id=seeded_tenants["job_a"],
            user_id=seeded_tenants["vendor_b"],  # Tampered user_id!
            attempt=1,
            raw_payload='{"job_id": "tampered"}',
        )

        def _session_factory():
            s = Session()
            try:
                yield s
            finally:
                s.close()

        try:
            outcome = process_queued_task(
                fake_queue,
                task,
                session_factory=_session_factory,
                prover_factory=_fake_prover_factory,
            )
            assert outcome == "rejected_owner_mismatch"
            assert prover_called is False
            fake_queue.move_to_dead_letter.assert_called_once_with(task.raw_payload)
        finally:
            eng.dispose()

    def test_prover_rejects_job_sbom_owner_mismatch_before_reading_components(self, pg_admin_engine, seeded_tenants):
        # Create a mismatched job where job.user_id = vendor_b but sbom_upload_id = sbom_a (vendor_a)
        mismatched_job_id = uuid.uuid4()
        with pg_admin_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO zkp.proof_jobs (id, sbom_upload_id, snapshot_id, policy_id, user_id, status) "
                    "VALUES (:jid, :sid, :snap, :pol, :uid, 'pending')"
                ),
                {
                    "jid": mismatched_job_id,
                    "sid": seeded_tenants["sbom_a"],
                    "snap": seeded_tenants["snap_1"],
                    "pol": seeded_tenants["policy_1"],
                    "uid": seeded_tenants["vendor_b"],
                },
            )

        eng = _make_role_engine("zkp_zkp_worker_role")
        Session = sessionmaker(bind=eng)
        try:
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["vendor_b"])
                prover = ProverService(s)
                res = prover.process_job(mismatched_job_id, user_id=seeded_tenants["vendor_b"])
                assert res is not None
                assert res.status == "failed"
                assert "Missing upstream data references" in (res.error_message or "") or "Ownership mismatch" in (res.error_message or "")
        finally:
            eng.dispose()
            with pg_admin_engine.begin() as conn:
                conn.execute(text("DELETE FROM zkp.proof_jobs WHERE id = :jid"), {"jid": mismatched_job_id})

    def test_zkp_repository_get_job_fails_closed_when_unscoped(self, seeded_tenants):
        eng = _make_role_engine("zkp_zkp_api_role")
        Session = sessionmaker(bind=eng)
        try:
            with Session() as s:
                repo = ZKPRepository(s)
                # No user_id and no session tenant context -> fails closed
                assert repo.get_job(seeded_tenants["job_a"]) is None
                assert repo.get_job_with_chunks(seeded_tenants["job_a"]) is None
                # Scoped call succeeds
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                assert repo.get_job(seeded_tenants["job_a"], user_id=seeded_tenants["vendor_a"]) is not None
        finally:
            eng.dispose()


# ==============================================================================
# GROUP E: Privilege Isolation
# ==============================================================================


class TestPrivilegeIsolation:
    def test_runtime_roles_non_superuser_and_nobypassrls(self, pg_admin_engine):
        with pg_admin_engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole "
                    "FROM pg_roles WHERE rolname = ANY(:roles)"
                ),
                {"roles": list(RUNTIME_ROLES)},
            ).all()
        assert len(rows) == len(RUNTIME_ROLES)
        for name, is_super, is_bypass, is_createdb, is_createrole in rows:
            assert is_super is False, f"{name} must not be superuser"
            assert is_bypass is False, f"{name} must not have BYPASSRLS"
            assert is_createdb is False, f"{name} must not have CREATEDB"
            assert is_createrole is False, f"{name} must not have CREATEROLE"

    def test_runtime_roles_cannot_ddl_disable_rls_or_touch_alembic(self):
        for role in RUNTIME_ROLES:
            eng = _make_role_engine(role)
            try:
                with eng.connect() as conn:
                    for stmt in (
                        "CREATE TABLE sbom.evil (id int)",
                        "ALTER TABLE sbom.sbom_uploads DISABLE ROW LEVEL SECURITY",
                        "CREATE POLICY p_evil ON sbom.sbom_uploads FOR ALL USING (true)",
                        "SELECT * FROM public.alembic_version",
                    ):
                        with pytest.raises((ProgrammingError, DBAPIError)):
                            conn.execute(text(stmt))
                        conn.rollback()

                    # Attempting GRANT by a non-grantor either raises InsufficientPrivilege or grants zero privileges
                    try:
                        conn.execute(text("GRANT ALL ON sbom.sbom_uploads TO PUBLIC"))
                    except (ProgrammingError, DBAPIError):
                        conn.rollback()
                    pub_grants = conn.execute(
                        text(
                            "SELECT count(*) FROM information_schema.role_table_grants "
                            "WHERE grantee = 'PUBLIC' AND table_schema IN ('sbom','vulnerability','policy','zkp','verification')"
                        )
                    ).scalar()
                    assert pub_grants == 0
                    conn.rollback()
            finally:
                eng.dispose()

    def test_worker_cannot_access_users_or_verification_schema(self):
        eng = _make_role_engine("zkp_zkp_worker_role")
        try:
            with eng.connect() as conn:
                for stmt in (
                    "SELECT * FROM public.users",
                    "SELECT * FROM verification.verification_certificates",
                ):
                    with pytest.raises((ProgrammingError, DBAPIError)):
                        conn.execute(text(stmt))
                    conn.rollback()
        finally:
            eng.dispose()


# ==============================================================================
# GROUP F: Functional Compatibility
# ==============================================================================


class TestFunctionalCompatibility:
    def test_vendor_can_revoke_buyer_verified_certificate_and_buyer_cannot(self, pg_admin_engine, seeded_tenants):
        eng = _make_role_engine("zkp_verification_role")
        Session = sessionmaker(bind=eng)
        try:
            with Session() as s:
                # Buyer A cannot revoke Vendor A's cert
                set_session_tenant_user_id(s, seeded_tenants["buyer_a"])
                svc = VerificationService(s)
                assert svc.revoke_certificate(seeded_tenants["cert_a"], seeded_tenants["buyer_a"], "no", user_role="buyer") is None

                # Vendor A CAN revoke Buyer A's cert on Vendor A's proof job (Finding 3A-05)
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                revoked = svc.revoke_certificate(seeded_tenants["cert_a"], seeded_tenants["vendor_a"], "compromised", user_role="vendor")
                assert revoked is not None
                assert revoked.is_revoked is True
        finally:
            eng.dispose()
            with pg_admin_engine.begin() as conn:
                conn.execute(
                    text("UPDATE verification.verification_certificates SET is_revoked = false, revoked_at = NULL, revoked_reason = NULL, revoked_by = NULL WHERE id = :id"),
                    {"id": seeded_tenants["cert_a"]},
                )

    def test_public_certificate_validation_works_without_tenant_context(self, seeded_tenants):
        eng = _make_role_engine("zkp_verification_role")
        Session = sessionmaker(bind=eng)
        try:
            with Session() as s:
                svc = VerificationService(s)
                res = svc.validate_certificate(seeded_tenants["cert_a"])
                assert res["valid"] is True
                assert res["reason"] == "certificate_active"
                # Direct table query without tenant context still fails closed!
                assert s.execute(text("SELECT count(*) FROM verification.verification_certificates")).scalar() == 0
        finally:
            eng.dispose()

    def test_admin_can_inspect_cross_tenant_records(self, seeded_tenants):
        eng = _make_role_engine("zkp_sbom_role")
        Session = sessionmaker(bind=eng)
        try:
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["admin"])
                sboms = [r[0] for r in s.execute(text("SELECT id FROM sbom.sbom_uploads")).all()]
                assert seeded_tenants["sbom_a"] in sboms
                assert seeded_tenants["sbom_b"] in sboms
        finally:
            eng.dispose()


# ==============================================================================
# GROUP G: Master Prompt 30 Blocker Remediation Tests (29-01, 29-03, 29-04)
# ==============================================================================


class TestMasterPrompt30BlockerRemediation:
    def test_finding_29_01_verification_role_admin_user_deletion_and_non_admin_denial(self, pg_admin_engine, seeded_tenants):
        """FINDING-29-01: zkp_verification_role can DELETE public.users as admin, but not as non-admin."""
        disposable_uid = uuid.uuid4()
        with pg_admin_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO public.users (id, username, hashed_password, role, is_active) "
                    "VALUES (:id, :u, 'hash', 'buyer', true)"
                ),
                {"id": disposable_uid, "u": f"del_{disposable_uid.hex[:8]}"},
            )

        eng = _make_role_engine("zkp_verification_role")
        Session = sessionmaker(bind=eng)
        try:
            # Non-admin (vendor_a) cannot delete another user (0 rows affected under RLS)
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                res_non_admin = s.execute(
                    text("DELETE FROM public.users WHERE id = :id"),
                    {"id": disposable_uid},
                )
                assert res_non_admin.rowcount == 0
                s.rollback()

            # Active admin CAN delete the disposable user via zkp_verification_role
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["admin"])
                res_admin = s.execute(
                    text("DELETE FROM public.users WHERE id = :id"),
                    {"id": disposable_uid},
                )
                assert res_admin.rowcount == 1
                s.commit()
        finally:
            eng.dispose()
            with pg_admin_engine.begin() as conn:
                conn.execute(text("DELETE FROM public.users WHERE id = :id"), {"id": disposable_uid})

    def test_finding_29_03_admin_proof_job_retrieval_and_non_admin_isolation(self, seeded_tenants):
        """FINDING-29-03: Admin retrieves vendor job via get_proof_job route / get_job_admin; vendor/buyer/unscoped remain restricted."""
        from fastapi import HTTPException
        from types import SimpleNamespace
        from zkp_service.app.api.routes.zkp_routes import get_proof_job

        eng = _make_role_engine("zkp_zkp_api_role")
        Session = sessionmaker(bind=eng)
        try:
            # 1. Admin retrieving Vendor A's proof job succeeds
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["admin"])
                admin_user = SimpleNamespace(id=seeded_tenants["admin"], role="admin", is_active=True)
                job = get_proof_job(seeded_tenants["job_a"], db=s, current_user=admin_user)
                assert job.id == seeded_tenants["job_a"]

            # 2. Vendor A retrieving own job succeeds
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                va_user = SimpleNamespace(id=seeded_tenants["vendor_a"], role="vendor", is_active=True)
                job = get_proof_job(seeded_tenants["job_a"], db=s, current_user=va_user)
                assert job.id == seeded_tenants["job_a"]

            # 3. Vendor A attempting to retrieve Vendor B's job gets 404
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                va_user = SimpleNamespace(id=seeded_tenants["vendor_a"], role="vendor", is_active=True)
                with pytest.raises(HTTPException) as exc:
                    get_proof_job(seeded_tenants["job_b"], db=s, current_user=va_user)
                assert exc.value.status_code == 404

            # 4. Buyer attempting to retrieve job gets 403
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["buyer_a"])
                ba_user = SimpleNamespace(id=seeded_tenants["buyer_a"], role="buyer", is_active=True)
                with pytest.raises(HTTPException) as exc:
                    get_proof_job(seeded_tenants["job_a"], db=s, current_user=ba_user)
                assert exc.value.status_code == 403

            # 5. Missing job returns 404
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["admin"])
                admin_user = SimpleNamespace(id=seeded_tenants["admin"], role="admin", is_active=True)
                with pytest.raises(HTTPException) as exc:
                    get_proof_job(uuid.uuid4(), db=s, current_user=admin_user)
                assert exc.value.status_code == 404

            # 6. Unscoped repo.get_job fails closed unless explicit get_job_admin is used
            with Session() as s:
                repo = ZKPRepository(s)
                assert repo.get_job(seeded_tenants["job_a"]) is None
        finally:
            eng.dispose()

    def test_finding_29_04_buyer_ecosystem_validation_and_share_boundaries(self, pg_admin_engine, seeded_tenants):
        """FINDING-29-04: Buyer validates ecosystems via active ProofShare without direct component access; revoked/expired/unrelated fail closed."""
        from datetime import datetime, timedelta, timezone
        from verification_service.app.repositories.verification_repository import VerificationRepository

        # Update seeded records so job_a, sbom_a, comp_a, snap_1, policy_1 satisfy validate_authoritative_records
        revoked_share_id = uuid.uuid4()
        expired_share_id = uuid.uuid4()
        with pg_admin_engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE sbom.sbom_uploads SET sbom_root = '0xsbom_a', status = 'committed' WHERE id = :id"
                ),
                {"id": seeded_tenants["sbom_a"]},
            )
            conn.execute(
                text(
                    "UPDATE sbom.components SET purl = 'pkg:npm/pkg-a@1.0.0', purl_canonical = 'pkg:npm/pkg-a@1.0.0' WHERE id = :id"
                ),
                {"id": seeded_tenants["comp_a"]},
            )
            conn.execute(
                text(
                    "UPDATE vulnerability.vulnerability_snapshots "
                    "SET authoritative_smt_root = '0xvuln_1', expires_at = :exp, "
                    "provenance_json = '{\"source\":\"osv\",\"ecosystems_covered\":[\"npm\"]}' "
                    "WHERE id = :id"
                ),
                {"id": seeded_tenants["snap_1"], "exp": datetime.now(timezone.utc) + timedelta(days=30)},
            )
            conn.execute(
                text("UPDATE policy.security_policies SET policy_hash = '0xpol_1', is_active = 1 WHERE id = :id"),
                {"id": seeded_tenants["policy_1"]},
            )
            conn.execute(
                text(
                    "UPDATE zkp.proof_jobs "
                    "SET status = 'completed', sbom_root = '0xsbom_a', vulnerability_db_root = '0xvuln_1', policy_hash = '0xpol_1' "
                    "WHERE id = :id"
                ),
                {"id": seeded_tenants["job_a"]},
            )
            # Revoked share for buyer_b on job_a
            conn.execute(
                text(
                    "INSERT INTO verification.proof_shares "
                    "(id, proof_job_id, vendor_id, share_token, recipient_role, recipient_user_id, is_revoked, revoked_at) "
                    "VALUES (:id, :jid, :vid, :tok, 'buyer', :rid, true, now())"
                ),
                {
                    "id": revoked_share_id,
                    "jid": seeded_tenants["job_a"],
                    "vid": seeded_tenants["vendor_a"],
                    "tok": f"rev_{revoked_share_id.hex[:8]}",
                    "rid": seeded_tenants["buyer_b"],
                },
            )
            # Expired share for buyer_b on job_a
            conn.execute(
                text(
                    "INSERT INTO verification.proof_shares "
                    "(id, proof_job_id, vendor_id, share_token, recipient_role, recipient_user_id, is_revoked, expires_at) "
                    "VALUES (:id, :jid, :vid, :tok, 'buyer', :rid, false, :exp)"
                ),
                {
                    "id": expired_share_id,
                    "jid": seeded_tenants["job_a"],
                    "vid": seeded_tenants["vendor_a"],
                    "tok": f"exp_{expired_share_id.hex[:8]}",
                    "rid": seeded_tenants["buyer_b"],
                    "exp": datetime.now(timezone.utc) - timedelta(hours=1),
                },
            )

        eng = _make_role_engine("zkp_verification_role")
        Session = sessionmaker(bind=eng)
        try:
            with Session() as s:
                repo = VerificationRepository(s)

                # 1. Authorized Buyer A via active ProofShare succeeds AND still cannot query sbom.components directly
                set_session_tenant_user_id(s, seeded_tenants["buyer_a"])
                assert s.execute(text("SELECT count(*) FROM sbom.components")).scalar() == 0
                assert repo.validate_authoritative_records(
                    "0xsbom_a", "0xvuln_1", "0xpol_1", require_active_policy=True, proof_job_id=seeded_tenants["job_a"]
                ) is True

                # 2. Vendor owner succeeds
                set_session_tenant_user_id(s, seeded_tenants["vendor_a"])
                assert repo.validate_authoritative_records(
                    "0xsbom_a", "0xvuln_1", "0xpol_1", require_active_policy=True, proof_job_id=seeded_tenants["job_a"]
                ) is True

                # 3. Admin succeeds
                set_session_tenant_user_id(s, seeded_tenants["admin"])
                assert repo.validate_authoritative_records(
                    "0xsbom_a", "0xvuln_1", "0xpol_1", require_active_policy=True, proof_job_id=seeded_tenants["job_a"]
                ) is True

                # 4. Unrelated / revoked / expired Buyer B fails closed (0 rows from helper)
                set_session_tenant_user_id(s, seeded_tenants["buyer_b"])
                assert s.execute(
                    text("SELECT * FROM app_security.list_authorized_sbom_ecosystems(:sid, :jid)"),
                    {"sid": seeded_tenants["sbom_a"], "jid": seeded_tenants["job_a"]},
                ).all() == []

                # 5. Arbitrary SBOM UUID without matching proof_job_id fails closed for Buyer A
                assert s.execute(
                    text("SELECT * FROM app_security.list_authorized_sbom_ecosystems(:sid, NULL)"),
                    {"sid": seeded_tenants["sbom_b"]},
                ).all() == []

                # 6. Missing or malformed context fails closed
                clear_session_tenant_user_id(s)
                assert s.execute(
                    text("SELECT * FROM app_security.list_authorized_sbom_ecosystems(:sid, :jid)"),
                    {"sid": seeded_tenants["sbom_a"], "jid": seeded_tenants["job_a"]},
                ).all() == []

            # 7. Incomplete ecosystem coverage is STILL rejected for Buyer A
            with pg_admin_engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE vulnerability.vulnerability_snapshots "
                        "SET provenance_json = '{\"source\":\"osv\",\"ecosystems_covered\":[\"pypi\"]}' "
                        "WHERE id = :id"
                    ),
                    {"id": seeded_tenants["snap_1"]},
                )
            with Session() as s:
                set_session_tenant_user_id(s, seeded_tenants["buyer_a"])
                repo = VerificationRepository(s)
                assert repo.validate_authoritative_records(
                    "0xsbom_a", "0xvuln_1", "0xpol_1", require_active_policy=True, proof_job_id=seeded_tenants["job_a"]
                ) is False
        finally:
            eng.dispose()
            with pg_admin_engine.begin() as conn:
                conn.execute(text("DELETE FROM verification.proof_shares WHERE id IN (:r, :e)"), {"r": revoked_share_id, "e": expired_share_id})
                conn.execute(text("UPDATE zkp.proof_jobs SET status = 'pending' WHERE id = :id"), {"id": seeded_tenants["job_a"]})
