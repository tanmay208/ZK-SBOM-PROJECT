"""Phase 4: dedicated PostgreSQL scheduler login role & session_user RLS isolation.

Revision ID: 026
Revises: 025
Create Date: 2026-12-15

Eliminates shared database login between vulnerability API (`zkp_vuln_role`) and
background scheduler worker (`zkp_vuln_scheduler_role`):
  - Provisions `zkp_vuln_scheduler_role` with LOGIN, NOINHERIT, NOSUPERUSER,
    NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS and zero membership
    in `zkp_vuln_role` or `zkp_security_owner`.
  - Updates `app_security.is_vuln_scheduler()` (SECURITY DEFINER, owned by
    `zkp_security_owner`, fixed search_path) to authorize strictly on
    `session_user = 'zkp_vuln_scheduler_role' AND app_security.current_user_id() IS NULL`.
  - Grants `zkp_vuln_scheduler_role` only the minimal schema, table, and
    function privileges required for scheduled source synchronization and
    durable system audit logging.
  - Preserves ENABLE + FORCE RLS and `trg_vulnerability_sources_scheduler_guard`.
"""

from typing import Sequence, Union

from alembic import op


revision: str = "026"
down_revision: Union[str, None] = "025"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zkp_vuln_scheduler_role') THEN
                CREATE ROLE zkp_vuln_scheduler_role WITH
                    LOGIN
                    NOINHERIT
                    NOSUPERUSER
                    NOCREATEDB
                    NOCREATEROLE
                    NOREPLICATION
                    NOBYPASSRLS;
            ELSE
                ALTER ROLE zkp_vuln_scheduler_role WITH
                    LOGIN
                    NOINHERIT
                    NOSUPERUSER
                    NOCREATEDB
                    NOCREATEROLE
                    NOREPLICATION
                    NOBYPASSRLS;
            END IF;
        END
        $$;

        CREATE OR REPLACE FUNCTION app_security.is_vuln_scheduler()
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path TO 'pg_catalog', 'public', 'app_security'
        AS $$
            SELECT session_user = 'zkp_vuln_scheduler_role'
               AND app_security.current_user_id() IS NULL;
        $$;

        ALTER FUNCTION app_security.is_vuln_scheduler() OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.is_vuln_scheduler() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION app_security.is_vuln_scheduler() TO zkp_vuln_role, zkp_vuln_scheduler_role;

        GRANT USAGE ON SCHEMA vulnerability, app_security TO zkp_vuln_scheduler_role;

        GRANT SELECT, UPDATE ON vulnerability.vulnerability_sources TO zkp_vuln_scheduler_role;
        GRANT SELECT, INSERT, UPDATE ON
            vulnerability.vulnerability_snapshots,
            vulnerability.snapshot_vulnerabilities,
            vulnerability.component_vulnerability_mappings
            TO zkp_vuln_scheduler_role;

        GRANT EXECUTE ON FUNCTION
            app_security.current_user_id(),
            app_security.is_admin(),
            app_security.record_system_audit_event(
                uuid, uuid, uuid,
                character varying, character varying, character varying,
                character varying, character varying, character varying,
                character varying, text, jsonb
            )
            TO zkp_vuln_scheduler_role;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.is_vuln_scheduler()
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SET search_path TO 'pg_catalog', 'public', 'app_security'
        AS $$
            SELECT CURRENT_USER IN ('zkp_vuln_role', 'zkp_security_owner')
               AND app_security.current_user_id() IS NULL
               AND pg_catalog.btrim(pg_catalog.current_setting('app.system_principal', true)) = 'vulnerability_scheduler';
        $$;

        ALTER FUNCTION app_security.is_vuln_scheduler() OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.is_vuln_scheduler() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION app_security.is_vuln_scheduler() TO zkp_vuln_role;

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zkp_vuln_scheduler_role') THEN
                REVOKE ALL ON ALL TABLES IN SCHEMA vulnerability FROM zkp_vuln_scheduler_role;
                REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app_security FROM zkp_vuln_scheduler_role;
                REVOKE ALL ON SCHEMA vulnerability, app_security FROM zkp_vuln_scheduler_role;
                DROP ROLE zkp_vuln_scheduler_role;
            END IF;
        END
        $$;
        """
    )
