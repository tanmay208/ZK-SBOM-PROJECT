"""Phase 4: dedicated scheduler system execution identity & scoped RLS.

Revision ID: 025
Revises: 024
Create Date: 2026-12-15

Removes any dependency on a human administrator UUID for scheduled background
vulnerability synchronization:
  - Adds `app_security.is_vuln_scheduler()` (restricted to `zkp_vuln_role` /
    `zkp_security_owner`, requiring `app_security.current_user_id() IS NULL`
    and `app.system_principal = 'vulnerability_scheduler'`).
  - Adds a BEFORE UPDATE trigger `trg_vulnerability_sources_scheduler_guard`
    preventing scheduler context from modifying admin-only configuration
    columns (`enabled`, `schedule_enabled`, `sync_interval_minutes`, `base_url`,
    `auth_mode`, `credential_env_var`, `max_retries`, `display_name`,
    `source_key`, `updated_by`).
  - Scopes RLS policies on `vulnerability.vulnerability_sources`,
    `vulnerability.vulnerability_snapshots`,
    `vulnerability.snapshot_vulnerabilities`, and
    `vulnerability.component_vulnerability_mappings` to permit system-owned
    scheduled sync operations while preserving ENABLE + FORCE RLS and
    human admin-only approval/freeze/revoke/config/delete controls.
"""

from typing import Sequence, Union

from alembic import op


revision: str = "025"
down_revision: Union[str, None] = "024"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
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

        REVOKE ALL ON FUNCTION app_security.is_vuln_scheduler() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION app_security.is_vuln_scheduler() TO zkp_vuln_role;

        CREATE OR REPLACE FUNCTION app_security.guard_vuln_source_scheduler_update()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path TO 'pg_catalog', 'public', 'app_security'
        AS $$
        BEGIN
            IF app_security.is_vuln_scheduler() AND NOT app_security.is_admin() THEN
                IF NEW.id IS DISTINCT FROM OLD.id
                   OR NEW.source_key IS DISTINCT FROM OLD.source_key
                   OR NEW.display_name IS DISTINCT FROM OLD.display_name
                   OR NEW.enabled IS DISTINCT FROM OLD.enabled
                   OR NEW.auth_mode IS DISTINCT FROM OLD.auth_mode
                   OR NEW.credential_env_var IS DISTINCT FROM OLD.credential_env_var
                   OR NEW.base_url IS DISTINCT FROM OLD.base_url
                   OR NEW.schedule_enabled IS DISTINCT FROM OLD.schedule_enabled
                   OR NEW.sync_interval_minutes IS DISTINCT FROM OLD.sync_interval_minutes
                   OR NEW.max_retries IS DISTINCT FROM OLD.max_retries
                   OR (NEW.updated_by IS NOT NULL AND NEW.updated_by IS DISTINCT FROM OLD.updated_by) THEN
                    RAISE EXCEPTION 'Scheduler system principal cannot modify admin source configuration or attribute updates to a human user';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;

        REVOKE ALL ON FUNCTION app_security.guard_vuln_source_scheduler_update() FROM PUBLIC;

        DROP TRIGGER IF EXISTS trg_vulnerability_sources_scheduler_guard ON vulnerability.vulnerability_sources;
        CREATE TRIGGER trg_vulnerability_sources_scheduler_guard
            BEFORE UPDATE ON vulnerability.vulnerability_sources
            FOR EACH ROW
            EXECUTE FUNCTION app_security.guard_vuln_source_scheduler_update();

        -- vulnerability.vulnerability_sources (SELECT & guarded UPDATE for scheduler; INSERT/DELETE admin-only)
        DROP POLICY IF EXISTS rls_vulnerability_sources_select ON vulnerability.vulnerability_sources;
        CREATE POLICY rls_vulnerability_sources_select ON vulnerability.vulnerability_sources
            FOR SELECT
            USING (app_security.is_admin() OR app_security.is_vuln_scheduler());

        DROP POLICY IF EXISTS rls_vulnerability_sources_update ON vulnerability.vulnerability_sources;
        CREATE POLICY rls_vulnerability_sources_update ON vulnerability.vulnerability_sources
            FOR UPDATE
            USING (app_security.is_admin() OR app_security.is_vuln_scheduler())
            WITH CHECK (app_security.is_admin() OR app_security.is_vuln_scheduler());

        -- vulnerability.vulnerability_snapshots (pending system ingestion only; approve/freeze/revoke/delete admin-only)
        DROP POLICY IF EXISTS rls_vulnerability_snapshots_select ON vulnerability.vulnerability_snapshots;
        CREATE POLICY rls_vulnerability_snapshots_select ON vulnerability.vulnerability_snapshots
            FOR SELECT
            USING ((app_security.current_user_id() IS NOT NULL) OR app_security.is_vuln_scheduler());

        DROP POLICY IF EXISTS rls_vulnerability_snapshots_insert ON vulnerability.vulnerability_snapshots;
        CREATE POLICY rls_vulnerability_snapshots_insert ON vulnerability.vulnerability_snapshots
            FOR INSERT
            WITH CHECK (
                app_security.is_admin()
                OR (app_security.is_vuln_scheduler() AND created_by IS NULL AND status = 'pending')
            );

        DROP POLICY IF EXISTS rls_vulnerability_snapshots_update ON vulnerability.vulnerability_snapshots;
        CREATE POLICY rls_vulnerability_snapshots_update ON vulnerability.vulnerability_snapshots
            FOR UPDATE
            USING (
                app_security.is_admin()
                OR (app_security.is_vuln_scheduler() AND created_by IS NULL AND status = 'pending')
            )
            WITH CHECK (
                app_security.is_admin()
                OR (app_security.is_vuln_scheduler() AND created_by IS NULL AND status = 'pending')
            );

        -- vulnerability.snapshot_vulnerabilities & component_vulnerability_mappings
        DROP POLICY IF EXISTS rls_snapshot_vulnerabilities_select ON vulnerability.snapshot_vulnerabilities;
        CREATE POLICY rls_snapshot_vulnerabilities_select ON vulnerability.snapshot_vulnerabilities
            FOR SELECT
            USING ((app_security.current_user_id() IS NOT NULL) OR app_security.is_vuln_scheduler());

        DROP POLICY IF EXISTS rls_snapshot_vulnerabilities_insert ON vulnerability.snapshot_vulnerabilities;
        CREATE POLICY rls_snapshot_vulnerabilities_insert ON vulnerability.snapshot_vulnerabilities
            FOR INSERT
            WITH CHECK (app_security.is_admin() OR app_security.is_vuln_scheduler());

        DROP POLICY IF EXISTS rls_snapshot_vulnerabilities_update ON vulnerability.snapshot_vulnerabilities;
        CREATE POLICY rls_snapshot_vulnerabilities_update ON vulnerability.snapshot_vulnerabilities
            FOR UPDATE
            USING (app_security.is_admin() OR app_security.is_vuln_scheduler())
            WITH CHECK (app_security.is_admin() OR app_security.is_vuln_scheduler());

        DROP POLICY IF EXISTS rls_component_vulnerability_mappings_select ON vulnerability.component_vulnerability_mappings;
        CREATE POLICY rls_component_vulnerability_mappings_select ON vulnerability.component_vulnerability_mappings
            FOR SELECT
            USING ((app_security.current_user_id() IS NOT NULL) OR app_security.is_vuln_scheduler());

        DROP POLICY IF EXISTS rls_component_vulnerability_mappings_insert ON vulnerability.component_vulnerability_mappings;
        CREATE POLICY rls_component_vulnerability_mappings_insert ON vulnerability.component_vulnerability_mappings
            FOR INSERT
            WITH CHECK (app_security.is_admin() OR app_security.is_vuln_scheduler());

        DROP POLICY IF EXISTS rls_component_vulnerability_mappings_update ON vulnerability.component_vulnerability_mappings;
        CREATE POLICY rls_component_vulnerability_mappings_update ON vulnerability.component_vulnerability_mappings
            FOR UPDATE
            USING (app_security.is_admin() OR app_security.is_vuln_scheduler())
            WITH CHECK (app_security.is_admin() OR app_security.is_vuln_scheduler());
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP POLICY IF EXISTS rls_component_vulnerability_mappings_update ON vulnerability.component_vulnerability_mappings;
        CREATE POLICY rls_component_vulnerability_mappings_update ON vulnerability.component_vulnerability_mappings
            FOR UPDATE USING (app_security.is_admin()) WITH CHECK (app_security.is_admin());

        DROP POLICY IF EXISTS rls_component_vulnerability_mappings_insert ON vulnerability.component_vulnerability_mappings;
        CREATE POLICY rls_component_vulnerability_mappings_insert ON vulnerability.component_vulnerability_mappings
            FOR INSERT WITH CHECK (app_security.is_admin());

        DROP POLICY IF EXISTS rls_component_vulnerability_mappings_select ON vulnerability.component_vulnerability_mappings;
        CREATE POLICY rls_component_vulnerability_mappings_select ON vulnerability.component_vulnerability_mappings
            FOR SELECT USING (app_security.current_user_id() IS NOT NULL);

        DROP POLICY IF EXISTS rls_snapshot_vulnerabilities_update ON vulnerability.snapshot_vulnerabilities;
        CREATE POLICY rls_snapshot_vulnerabilities_update ON vulnerability.snapshot_vulnerabilities
            FOR UPDATE USING (app_security.is_admin()) WITH CHECK (app_security.is_admin());

        DROP POLICY IF EXISTS rls_snapshot_vulnerabilities_insert ON vulnerability.snapshot_vulnerabilities;
        CREATE POLICY rls_snapshot_vulnerabilities_insert ON vulnerability.snapshot_vulnerabilities
            FOR INSERT WITH CHECK (app_security.is_admin());

        DROP POLICY IF EXISTS rls_snapshot_vulnerabilities_select ON vulnerability.snapshot_vulnerabilities;
        CREATE POLICY rls_snapshot_vulnerabilities_select ON vulnerability.snapshot_vulnerabilities
            FOR SELECT USING (app_security.current_user_id() IS NOT NULL);

        DROP POLICY IF EXISTS rls_vulnerability_snapshots_update ON vulnerability.vulnerability_snapshots;
        CREATE POLICY rls_vulnerability_snapshots_update ON vulnerability.vulnerability_snapshots
            FOR UPDATE USING (app_security.is_admin()) WITH CHECK (app_security.is_admin());

        DROP POLICY IF EXISTS rls_vulnerability_snapshots_insert ON vulnerability.vulnerability_snapshots;
        CREATE POLICY rls_vulnerability_snapshots_insert ON vulnerability.vulnerability_snapshots
            FOR INSERT WITH CHECK (app_security.is_admin());

        DROP POLICY IF EXISTS rls_vulnerability_snapshots_select ON vulnerability.vulnerability_snapshots;
        CREATE POLICY rls_vulnerability_snapshots_select ON vulnerability.vulnerability_snapshots
            FOR SELECT USING (app_security.current_user_id() IS NOT NULL);

        DROP POLICY IF EXISTS rls_vulnerability_sources_update ON vulnerability.vulnerability_sources;
        CREATE POLICY rls_vulnerability_sources_update ON vulnerability.vulnerability_sources
            FOR UPDATE USING (app_security.is_admin()) WITH CHECK (app_security.is_admin());

        DROP POLICY IF EXISTS rls_vulnerability_sources_select ON vulnerability.vulnerability_sources;
        CREATE POLICY rls_vulnerability_sources_select ON vulnerability.vulnerability_sources
            FOR SELECT USING (app_security.is_admin());

        DROP TRIGGER IF EXISTS trg_vulnerability_sources_scheduler_guard ON vulnerability.vulnerability_sources;
        DROP FUNCTION IF EXISTS app_security.guard_vuln_source_scheduler_update();
        DROP FUNCTION IF EXISTS app_security.is_vuln_scheduler();
        """
    )
