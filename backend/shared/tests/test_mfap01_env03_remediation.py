"""
Unit and contract regression tests for MFAP-01-ENV-03 remediation:
  - FINDING-ENV02-01: PG 17 `zkp_security_owner` non-superuser bootstrap helper
  - FINDING-ENV02-02: `public` platform-role privilege inspector & revoke SQL contract
  - FINDING-ENV02-03: Frozen migration `026` preflight detector
  - FINDING-ENV02-04: Bounded connection-pool defaults, budget & port-6543 safety
  - FINDING-ENV02-05: Fail-closed `REDIS_URL`/TLS, Supavisor format & Compose wiring
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from scripts.pg17_migration_preflight import (
    apply_security_owner_bootstrap,
    check_migration_026_preflight,
    inspect_public_platform_privileges,
    inspect_security_owner_bootstrap,
)
from shared.config import (
    ConfigurationError,
    DatabaseSettings,
    validate_config,
    validate_pool_budget,
    validate_pooler_advisory_lock_safety,
    validate_redis_url,
    validate_supavisor_username,
)
from zkp_service.app.core.queue import QueueUnavailableError, get_redis_url

REPO_ROOT = Path(__file__).resolve().parents[3]


def _make_conn(
    *,
    executor: str = "postgres",
    executor_flags: dict | None = None,
    target_role_flags: dict | None = None,
    membership_rows: list[dict] | None = None,
    server_version_num: int = 170011,
    createrole_self_grant: str = "",
):
    """Build a lightweight mocked SQLAlchemy Connection for preflight tests."""
    conn = MagicMock()
    executed: list[str] = []

    exec_flags = executor_flags or {
        "rolname": executor,
        "rolsuper": False,
        "rolcreatedb": True,
        "rolcreaterole": True,
        "rolcanlogin": True,
        "rolreplication": False,
        "rolbypassrls": True,
        "rolinherit": True,
    }

    def _execute(stmt, params=None):
        sql = str(stmt)
        executed.append(sql)
        result = MagicMock()
        if "current_setting('server_version_num')" in sql:
            result.mappings.return_value.one.return_value = {
                "current_user": executor,
                "server_version_num": server_version_num,
                "createrole_self_grant": createrole_self_grant,
            }
            return result
        if "FROM pg_catalog.pg_roles" in sql:
            rn = (params or {}).get("role_name")
            if rn == executor:
                result.mappings.return_value.first.return_value = exec_flags
            else:
                result.mappings.return_value.first.return_value = target_role_flags
            return result
        if "FROM pg_catalog.pg_auth_members" in sql:
            result.mappings.return_value.all.return_value = membership_rows or []
            return result
        return result

    conn.execute.side_effect = _execute
    return conn, executed


class TestPg17BootstrapAndPreflight026:
    def test_bootstrap_needs_bootstrap_when_absent(self):
        conn, _ = _make_conn(target_role_flags=None)
        res = inspect_security_owner_bootstrap(conn)
        assert res["status"] == "NEEDS_BOOTSTRAP"
        assert len(res["required_sql"]) == 2
        assert "NOLOGIN NOSUPERUSER" in res["required_sql"][0]
        assert "WITH SET TRUE, INHERIT TRUE" in res["required_sql"][1]

    def test_bootstrap_needs_membership_grant_when_missing_set_or_inherit(self):
        compliant_owner = {
            "rolname": "zkp_security_owner",
            "rolsuper": False,
            "rolcreatedb": False,
            "rolcreaterole": False,
            "rolcanlogin": False,
            "rolreplication": False,
            "rolbypassrls": False,
            "rolinherit": True,
        }
        conn, _ = _make_conn(
            target_role_flags=compliant_owner,
            membership_rows=[{"admin_option": True, "inherit_option": False, "set_option": True}],
        )
        res = inspect_security_owner_bootstrap(conn)
        assert res["status"] == "NEEDS_MEMBERSHIP_GRANT"
        assert len(res["required_sql"]) == 1

    def test_bootstrap_ready_when_compliant_and_set_inherit(self):
        compliant_owner = {
            "rolname": "zkp_security_owner",
            "rolsuper": False,
            "rolcreatedb": False,
            "rolcreaterole": False,
            "rolcanlogin": False,
            "rolreplication": False,
            "rolbypassrls": False,
            "rolinherit": True,
        }
        conn, executed = _make_conn(
            target_role_flags=compliant_owner,
            membership_rows=[{"admin_option": False, "inherit_option": True, "set_option": True}],
        )
        res = apply_security_owner_bootstrap(conn)
        assert res["applied"] is False
        assert res["after"]["status"] == "READY"
        assert not any("CREATE ROLE" in s or "GRANT " in s for s in executed)

    def test_bootstrap_fails_closed_on_incompatible_existing_role(self):
        bad_owner = {
            "rolname": "zkp_security_owner",
            "rolsuper": False,
            "rolcreatedb": False,
            "rolcreaterole": False,
            "rolcanlogin": True,  # unsafe
            "rolreplication": False,
            "rolbypassrls": True,  # unsafe
            "rolinherit": True,
        }
        conn, executed = _make_conn(target_role_flags=bad_owner)
        with pytest.raises(RuntimeError, match="incompatible"):
            apply_security_owner_bootstrap(conn)
        assert not any("CREATE ROLE" in s or "ALTER ROLE" in s or "DROP ROLE" in s for s in executed)

    def test_bootstrap_fails_closed_without_createrole_or_superuser(self):
        conn, executed = _make_conn(
            executor_flags={
                "rolname": "limited_user",
                "rolsuper": False,
                "rolcreatedb": False,
                "rolcreaterole": False,
                "rolcanlogin": True,
                "rolreplication": False,
                "rolbypassrls": False,
                "rolinherit": True,
            },
            executor="limited_user",
            target_role_flags=None,
        )
        with pytest.raises(RuntimeError, match="lacks CREATEROLE"):
            apply_security_owner_bootstrap(conn)
        assert not any("CREATE ROLE" in s for s in executed)

    def test_preflight_026_absent_safe(self):
        conn, _ = _make_conn(target_role_flags=None)
        res = check_migration_026_preflight(conn)
        assert res["status"] == "ABSENT_SAFE"
        assert res["safe_for_migration_026"] is True

    def test_preflight_026_existing_compliant_nonsuper_blocked(self):
        compliant_sched = {
            "rolname": "zkp_vuln_scheduler_role",
            "rolsuper": False,
            "rolcreatedb": False,
            "rolcreaterole": False,
            "rolcanlogin": True,
            "rolreplication": False,
            "rolbypassrls": False,
            "rolinherit": False,
        }
        conn, _ = _make_conn(target_role_flags=compliant_sched)
        res = check_migration_026_preflight(conn)
        assert res["status"] == "PRESENT_COMPLIANT_BLOCKED_BY_026_BUG"
        assert res["safe_for_migration_026"] is False

    def test_preflight_026_existing_incompatible_blocked(self):
        bad_sched = {
            "rolname": "zkp_vuln_scheduler_role",
            "rolsuper": False,
            "rolcreatedb": False,
            "rolcreaterole": False,
            "rolcanlogin": True,
            "rolreplication": False,
            "rolbypassrls": True,
            "rolinherit": True,
        }
        conn, _ = _make_conn(target_role_flags=bad_sched)
        res = check_migration_026_preflight(conn)
        assert res["status"] == "PRESENT_INCOMPATIBLE"
        assert res["safe_for_migration_026"] is False
        assert "rolbypassrls" in res["flag_mismatches"]
        assert "rolinherit" in res["flag_mismatches"]

    def test_public_privilege_inspector_flags_exposure(self):
        conn = MagicMock()
        r1, r2 = MagicMock(), MagicMock()
        r1.mappings.return_value.all.return_value = [
            {"table_schema": "public", "table_name": "users", "grantee": "service_role", "privileges": "SELECT"}
        ]
        r2.mappings.return_value.all.return_value = [
            {"definer": "postgres", "schema_name": "public", "obj_type": "r", "acl": "{service_role=arwdDxtm/postgres}"}
        ]
        conn.execute.side_effect = [r1, r2]
        res = inspect_public_platform_privileges(conn)
        assert res["clean"] is False
        assert res["exposed_table_grant_count"] == 1
        assert res["default_acl_platform_exposure_count"] == 1


class TestPoolBudgetAndPoolerSafety:
    def test_default_pool_sizing_fits_supabase_budget(self, monkeypatch):
        monkeypatch.delenv("DB_POOL_SIZE", raising=False)
        monkeypatch.delenv("DB_MAX_OVERFLOW", raising=False)
        s = DatabaseSettings()
        assert s.pool_size == 2
        assert s.max_overflow == 2
        assert s.max_total_connections == 4
        assert validate_pool_budget(s, service_count=7, connection_budget=60, reserved_connections=12) == 28

    def test_pool_budget_rejects_oversized_pool(self):
        s = DatabaseSettings(pool_size=5, max_overflow=10)
        with pytest.raises(ConfigurationError, match="exceeds available connection budget"):
            validate_pool_budget(s, service_count=7, connection_budget=60, reserved_connections=12)

    def test_validate_config_enforces_pool_budget_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        import secrets
        monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(32))
        monkeypatch.setenv("CERTIFICATE_SECRET_KEY", secrets.token_urlsafe(32))
        monkeypatch.setenv("REDIS_URL", "rediss://:testpw@cache.example.internal:6380/0")
        monkeypatch.setenv("CRYPTO_PROFILE", "prod")
        oversized = DatabaseSettings(
            host="db.example.internal",
            port=5432,
            user="zkp_sbom_role",
            password="p" * 16,
            name="postgres",
            ssl_mode="require",
            pool_size=5,
            max_overflow=10,
        )
        with pytest.raises(ConfigurationError, match="exceeds available connection budget"):
            validate_config(oversized)

    def test_port_6543_rejected_for_advisory_lock_workers(self):
        with pytest.raises(ConfigurationError, match="port 6543"):
            validate_pooler_advisory_lock_safety(6543, "zkp_zkp_worker_role")
        with pytest.raises(ConfigurationError, match="port 6543"):
            validate_pooler_advisory_lock_safety(6543, "zkp_vuln_scheduler_role.projref")
        validate_pooler_advisory_lock_safety(5432, "zkp_zkp_worker_role")

    def test_supavisor_username_format_check(self):
        bad = validate_supavisor_username("zkp_sbom_role", "aws-0-region.pooler.supabase.com")
        assert bad["valid"] is False
        assert bad["expected_format"] == "<role>.<project_ref>"
        good = validate_supavisor_username("zkp_sbom_role.myprojref", "aws-0-region.pooler.supabase.com")
        assert good["valid"] is True


class TestRedisFailClosedAndComposeContract:
    def test_validate_redis_url_enforces_explicit_and_tls(self):
        with pytest.raises(ConfigurationError, match="explicitly set"):
            validate_redis_url("", environment="production", require_explicit=True)
        with pytest.raises(ConfigurationError, match="scheme"):
            validate_redis_url("http://cache.internal:6379", environment="production")
        with pytest.raises(ConfigurationError, match="must use TLS"):
            validate_redis_url("redis://cache.internal:6379/0", environment="production")
        assert validate_redis_url("rediss://:testpw@cache.internal:6380/0", environment="production") == "rediss://:testpw@cache.internal:6380/0"
        assert validate_redis_url("redis://127.0.0.1:6379/0", environment="production") == "redis://127.0.0.1:6379/0"

    def test_queue_get_redis_url_fails_closed_in_deployed_envs(self, monkeypatch):
        monkeypatch.delenv("REDIS_URL", raising=False)
        for env_name in ("local_dev", "production", "stage_g"):
            monkeypatch.setenv("ENVIRONMENT", env_name)
            with pytest.raises(QueueUnavailableError, match="REDIS_URL"):
                get_redis_url()
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("REDIS_URL", "redis://redis.remote.example:6379/0")
        with pytest.raises(QueueUnavailableError, match="TLS"):
            get_redis_url()

    def test_docker_compose_hardened_contract(self):
        text = (REPO_ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
        assert "nginx@sha256:" in text
        for role in (
            "zkp_sbom_role",
            "zkp_vuln_role",
            "zkp_vuln_scheduler_role",
            "zkp_policy_role",
            "zkp_zkp_api_role",
            "zkp_zkp_worker_role",
            "zkp_verification_role",
        ):
            assert role in text
        assert "DB_POOL_SIZE=${DB_POOL_SIZE:-2}" in text
        assert "DB_MAX_OVERFLOW=${DB_MAX_OVERFLOW:-2}" in text
        assert "REDIS_URL=${REDIS_URL:?REDIS_URL must be set}" in text
        assert "vulnerability-worker:" in text
        assert "zkp-worker:" in text
        assert "DB_USER:-postgres" not in text
