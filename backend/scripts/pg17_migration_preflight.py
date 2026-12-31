"""
PostgreSQL 17 migration bootstrap, preflight, and privilege verification utility.

Addresses:
  - FINDING-ENV02-01 (P1): PG 17 non-superuser `createrole_self_grant=''` bootstrap
    for `zkp_security_owner` (`SET TRUE, INHERIT TRUE`).
  - FINDING-ENV02-02 (P1): Read-only audit of Supabase platform-role privileges
    (`anon`, `authenticated`, `service_role`) and `public` default ACLs.
  - FINDING-ENV02-03 (P2): Read-only preflight check detecting existing
    `zkp_vuln_scheduler_role` before running frozen migration `026`.

Safety guarantees:
  - Does NOT modify historical migrations `001`–`028`.
  - Never prints passwords, DSNs, or connection strings.
  - Dry-run by default for `bootstrap-owner`; mutates only when `--apply` is passed.
  - Refuses unsafe automatic role drops, ownership transfers, or attribute downgrades.
  - Never connects to live Supabase unless explicitly supplied via environment variables
    by an authorized operator outside automated tests.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection
from sqlalchemy.pool import NullPool

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

SECURITY_OWNER_ROLE = "zkp_security_owner"
SCHEDULER_ROLE = "zkp_vuln_scheduler_role"
PLATFORM_ROLES = ("anon", "authenticated", "service_role")
PUBLIC_SENSITIVE_TABLES = ("users", "alembic_version", "audit_events")
_SAFE_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")

EXPECTED_SECURITY_OWNER_FLAGS = {
    "rolsuper": False,
    "rolcreatedb": False,
    "rolcreaterole": False,
    "rolcanlogin": False,
    "rolreplication": False,
    "rolbypassrls": False,
}

EXPECTED_SCHEDULER_ROLE_FLAGS = {
    "rolsuper": False,
    "rolcreatedb": False,
    "rolcreaterole": False,
    "rolcanlogin": True,
    "rolreplication": False,
    "rolbypassrls": False,
    "rolinherit": False,
}


def _quote_ident(name: str) -> str:
    if not _SAFE_IDENT_RE.match(name):
        raise ValueError(f"Unsafe PostgreSQL identifier: {name!r}")
    return f'"{name}"'


def _fetch_role_flags(conn: Connection, role_name: str) -> dict[str, Any] | None:
    row = (
        conn.execute(
            text(
                """
                SELECT rolname, rolsuper, rolcreatedb, rolcreaterole,
                       rolcanlogin, rolreplication, rolbypassrls, rolinherit
                FROM pg_catalog.pg_roles
                WHERE rolname = :role_name
                """
            ),
            {"role_name": role_name},
        )
        .mappings()
        .first()
    )
    return dict(row) if row is not None else None


def _role_flag_mismatches(actual: dict[str, Any], expected: dict[str, bool]) -> dict[str, dict[str, Any]]:
    return {
        flag: {"expected": exp_val, "actual": actual.get(flag)}
        for flag, exp_val in expected.items()
        if actual.get(flag) is not exp_val
    }


def _fetch_membership_options(conn: Connection, role_name: str, member_name: str) -> dict[str, bool]:
    rows = (
        conn.execute(
            text(
                """
                SELECT m.admin_option, m.inherit_option, m.set_option
                FROM pg_catalog.pg_auth_members m
                JOIN pg_catalog.pg_roles r ON r.oid = m.roleid
                JOIN pg_catalog.pg_roles u ON u.oid = m.member
                WHERE r.rolname = :role_name
                  AND u.rolname = :member_name
                """
            ),
            {"role_name": role_name, "member_name": member_name},
        )
        .mappings()
        .all()
    )
    return {
        "has_membership": len(rows) > 0,
        "admin_option": any(bool(r["admin_option"]) for r in rows),
        "inherit_option": any(bool(r["inherit_option"]) for r in rows),
        "set_option": any(bool(r["set_option"]) for r in rows),
    }


def inspect_security_owner_bootstrap(conn: Connection) -> dict[str, Any]:
    """Read-only inspection of PG 17 `zkp_security_owner` bootstrap readiness."""
    identity = (
        conn.execute(
            text(
                """
                SELECT current_user,
                       current_setting('server_version_num')::int AS server_version_num,
                       current_setting('createrole_self_grant', true) AS createrole_self_grant
                """
            )
        )
        .mappings()
        .one()
    )
    executor_role = str(identity["current_user"])
    executor_flags = _fetch_role_flags(conn, executor_role) or {}
    owner_flags = _fetch_role_flags(conn, SECURITY_OWNER_ROLE)

    if owner_flags is None:
        return {
            "status": "NEEDS_BOOTSTRAP",
            "reason": f"Role '{SECURITY_OWNER_ROLE}' does not exist yet.",
            "executor_role": executor_role,
            "executor_is_superuser": bool(executor_flags.get("rolsuper", False)),
            "executor_can_createrole": bool(executor_flags.get("rolcreaterole", False)),
            "server_version_num": int(identity["server_version_num"]),
            "createrole_self_grant": str(identity["createrole_self_grant"] or ""),
            "role_exists": False,
            "flag_mismatches": {},
            "membership": {"has_membership": False, "admin_option": False, "inherit_option": False, "set_option": False},
            "required_sql": [
                (
                    f"CREATE ROLE {SECURITY_OWNER_ROLE} NOLOGIN NOSUPERUSER "
                    "NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;"
                ),
                (
                    f"GRANT {SECURITY_OWNER_ROLE} TO {_quote_ident(executor_role)} "
                    "WITH SET TRUE, INHERIT TRUE;"
                ),
            ],
        }

    mismatches = _role_flag_mismatches(owner_flags, EXPECTED_SECURITY_OWNER_FLAGS)
    if mismatches:
        return {
            "status": "INCOMPATIBLE_ROLE",
            "reason": f"Existing role '{SECURITY_OWNER_ROLE}' has unsafe or incompatible attributes.",
            "executor_role": executor_role,
            "executor_is_superuser": bool(executor_flags.get("rolsuper", False)),
            "executor_can_createrole": bool(executor_flags.get("rolcreaterole", False)),
            "server_version_num": int(identity["server_version_num"]),
            "createrole_self_grant": str(identity["createrole_self_grant"] or ""),
            "role_exists": True,
            "flag_mismatches": mismatches,
            "membership": _fetch_membership_options(conn, SECURITY_OWNER_ROLE, executor_role),
            "required_sql": [],
        }

    membership = _fetch_membership_options(conn, SECURITY_OWNER_ROLE, executor_role)
    is_super = bool(executor_flags.get("rolsuper", False))
    if is_super or (membership["set_option"] and membership["inherit_option"]):
        return {
            "status": "READY",
            "reason": "Role exists with compliant attributes and executor has required SET/INHERIT privileges.",
            "executor_role": executor_role,
            "executor_is_superuser": is_super,
            "executor_can_createrole": bool(executor_flags.get("rolcreaterole", False)),
            "server_version_num": int(identity["server_version_num"]),
            "createrole_self_grant": str(identity["createrole_self_grant"] or ""),
            "role_exists": True,
            "flag_mismatches": {},
            "membership": membership,
            "required_sql": [],
        }

    return {
        "status": "NEEDS_MEMBERSHIP_GRANT",
        "reason": (
            f"Executor '{executor_role}' lacks required SET/INHERIT membership in '{SECURITY_OWNER_ROLE}' "
            "(required by PG 17 when createrole_self_grant is empty)."
        ),
        "executor_role": executor_role,
        "executor_is_superuser": is_super,
        "executor_can_createrole": bool(executor_flags.get("rolcreaterole", False)),
        "server_version_num": int(identity["server_version_num"]),
        "createrole_self_grant": str(identity["createrole_self_grant"] or ""),
        "role_exists": True,
        "flag_mismatches": {},
        "membership": membership,
        "required_sql": [
            (
                f"GRANT {SECURITY_OWNER_ROLE} TO {_quote_ident(executor_role)} "
                "WITH SET TRUE, INHERIT TRUE;"
            )
        ],
    }


def apply_security_owner_bootstrap(conn: Connection) -> dict[str, Any]:
    """
    Safely execute PG 17 non-superuser bootstrap for `zkp_security_owner`.

    Fails closed without mutating anything if:
      - an existing `zkp_security_owner` role has incompatible/unsafe flags, or
      - the executor lacks SUPERUSER and CREATEROLE.
    """
    plan = inspect_security_owner_bootstrap(conn)
    if plan["status"] == "INCOMPATIBLE_ROLE":
        raise RuntimeError(f"Bootstrap aborted: {plan['reason']} mismatches={plan['flag_mismatches']}")
    if plan["status"] == "READY":
        return {"applied": False, "before": plan, "after": plan}

    if not plan["executor_is_superuser"] and not plan["executor_can_createrole"]:
        raise RuntimeError(
            f"Bootstrap aborted: executor '{plan['executor_role']}' lacks CREATEROLE and SUPERUSER."
        )

    for stmt in plan["required_sql"]:
        conn.execute(text(stmt))

    after = inspect_security_owner_bootstrap(conn)
    if after["status"] != "READY":
        raise RuntimeError(f"Bootstrap verification failed: status={after['status']} reason={after['reason']}")
    return {"applied": True, "before": plan, "after": after}


def check_migration_026_preflight(conn: Connection) -> dict[str, Any]:
    """
    Detect cluster-level `zkp_vuln_scheduler_role` state prior to frozen migration `026`.

    Background (FINDING-ENV02-03):
      Historical migration `026_scheduler_database_role_isolation.py` runs
      `ALTER ROLE zkp_vuln_scheduler_role WITH ... NOSUPERUSER ...` inside its `ELSE`
      branch whenever the role already exists. On PostgreSQL 17 non-superuser roles,
      specifying `NOSUPERUSER` raises InsufficientPrivilege even if already false.
    """
    identity = (
        conn.execute(
            text(
                """
                SELECT current_user,
                       current_setting('server_version_num')::int AS server_version_num
                """
            )
        )
        .mappings()
        .one()
    )
    executor_role = str(identity["current_user"])
    executor_flags = _fetch_role_flags(conn, executor_role) or {}
    is_super = bool(executor_flags.get("rolsuper", False))
    role_flags = _fetch_role_flags(conn, SCHEDULER_ROLE)

    if role_flags is None:
        return {
            "status": "ABSENT_SAFE",
            "safe_for_migration_026": True,
            "executor_role": executor_role,
            "executor_is_superuser": is_super,
            "server_version_num": int(identity["server_version_num"]),
            "role_exists": False,
            "flag_mismatches": {},
            "detail": f"Role '{SCHEDULER_ROLE}' does not exist; migration 026 CREATE ROLE branch is safe.",
        }

    mismatches = _role_flag_mismatches(role_flags, EXPECTED_SCHEDULER_ROLE_FLAGS)
    if mismatches:
        return {
            "status": "PRESENT_INCOMPATIBLE",
            "safe_for_migration_026": False,
            "executor_role": executor_role,
            "executor_is_superuser": is_super,
            "server_version_num": int(identity["server_version_num"]),
            "role_exists": True,
            "flag_mismatches": mismatches,
            "detail": (
                f"Role '{SCHEDULER_ROLE}' already exists with incompatible attributes; "
                "refusing automatic alteration or drop."
            ),
        }

    if is_super:
        return {
            "status": "PRESENT_COMPLIANT_SUPERUSER_OK",
            "safe_for_migration_026": True,
            "executor_role": executor_role,
            "executor_is_superuser": True,
            "server_version_num": int(identity["server_version_num"]),
            "role_exists": True,
            "flag_mismatches": {},
            "detail": f"Role '{SCHEDULER_ROLE}' exists and is compliant; superuser executor can run 026 ELSE branch.",
        }

    return {
        "status": "PRESENT_COMPLIANT_BLOCKED_BY_026_BUG",
        "safe_for_migration_026": False,
        "executor_role": executor_role,
        "executor_is_superuser": False,
        "server_version_num": int(identity["server_version_num"]),
        "role_exists": True,
        "flag_mismatches": {},
        "detail": (
            f"Role '{SCHEDULER_ROLE}' already exists with compliant attributes, but frozen migration 026's "
            "ELSE branch invokes ALTER ROLE ... NOSUPERUSER, which fails under non-superuser PostgreSQL 17. "
            "Use a clean cluster/database recovery or obtain explicit authorization before altering migration 026."
        ),
    }


def inspect_public_platform_privileges(conn: Connection) -> dict[str, Any]:
    """Read-only audit of `anon`, `authenticated`, `service_role` privileges in schema `public`."""
    grants = [
        dict(row)
        for row in conn.execute(
            text(
                """
                SELECT table_schema, table_name, grantee,
                       string_agg(privilege_type, ',' ORDER BY privilege_type) AS privileges
                FROM information_schema.role_table_grants
                WHERE table_schema = 'public'
                  AND table_name = ANY(:tables)
                  AND grantee = ANY(:roles)
                GROUP BY table_schema, table_name, grantee
                ORDER BY table_name, grantee
                """
            ),
            {"tables": list(PUBLIC_SENSITIVE_TABLES), "roles": list(PLATFORM_ROLES)},
        )
        .mappings()
        .all()
    ]
    default_acls = [
        dict(row)
        for row in conn.execute(
            text(
                """
                SELECT r.rolname AS definer,
                       n.nspname AS schema_name,
                       d.defaclobjtype::text AS obj_type,
                       d.defaclacl::text AS acl
                FROM pg_catalog.pg_default_acl d
                JOIN pg_catalog.pg_roles r ON r.oid = d.defaclrole
                JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
                WHERE n.nspname = 'public'
                ORDER BY r.rolname, d.defaclobjtype
                """
            )
        )
        .mappings()
        .all()
    ]
    default_acl_exposure = [
        entry
        for entry in default_acls
        if any(f"{role}=" in (entry.get("acl") or "") for role in PLATFORM_ROLES)
    ]
    return {
        "exposed_table_grants": grants,
        "exposed_table_grant_count": len(grants),
        "public_default_acls": default_acls,
        "default_acl_platform_exposure_count": len(default_acl_exposure),
        "clean": len(grants) == 0 and len(default_acl_exposure) == 0,
    }


def _build_engine_from_env():
    from shared.config import get_db_settings

    settings = get_db_settings()
    return create_engine(settings.url, poolclass=NullPool, isolation_level="AUTOCOMMIT")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="PostgreSQL 17 migration bootstrap, preflight, and public privilege inspector."
    )
    parser.add_argument(
        "--action",
        required=True,
        choices=("bootstrap-owner", "preflight-026", "check-public-privileges"),
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply bootstrap SQL (only valid with --action bootstrap-owner).",
    )
    args = parser.parse_args(argv)

    if args.apply and args.action != "bootstrap-owner":
        print(json.dumps({"error": "--apply is only valid with --action bootstrap-owner"}))
        return 2

    engine = _build_engine_from_env()
    try:
        with engine.connect() as conn:
            if args.action == "bootstrap-owner":
                if args.apply:
                    result = apply_security_owner_bootstrap(conn)
                    print(json.dumps(result, indent=2))
                    return 0
                result = inspect_security_owner_bootstrap(conn)
                print(json.dumps(result, indent=2))
                return 0 if result["status"] == "READY" else 1

            if args.action == "preflight-026":
                result = check_migration_026_preflight(conn)
                print(json.dumps(result, indent=2))
                return 0 if result["safe_for_migration_026"] else 1

            result = inspect_public_platform_privileges(conn)
            print(json.dumps(result, indent=2))
            return 0 if result["clean"] else 1
    except Exception as exc:
        print(json.dumps({"error_type": type(exc).__name__, "error": str(exc)}))
        return 1
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
