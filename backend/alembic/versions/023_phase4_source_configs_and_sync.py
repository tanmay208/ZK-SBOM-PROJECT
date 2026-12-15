"""Phase 4: vulnerability source configuration and sync state.

Revision ID: 023
Revises: 022
Create Date: 2026-12-15

Adds:
  - vulnerability.vulnerability_sources (admin-only global source config,
    credential env var metadata, sync status, rate-limit & cursor state)
  - ENABLE + FORCE ROW LEVEL SECURITY (admin-only SELECT/INSERT/UPDATE/DELETE)
  - Least-privilege grants to zkp_vuln_role only
"""

from typing import Sequence, Union

from alembic import op


revision: str = "023"
down_revision: Union[str, None] = "022"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS vulnerability.vulnerability_sources (
            id uuid PRIMARY KEY,
            source_key varchar(32) NOT NULL UNIQUE,
            display_name varchar(128) NOT NULL,
            enabled boolean NOT NULL DEFAULT true,
            auth_mode varchar(32) NOT NULL DEFAULT 'none',
            credential_env_var varchar(64) NULL,
            base_url varchar(255) NULL,
            last_sync_attempt_at timestamptz NULL,
            last_sync_success_at timestamptz NULL,
            last_sync_status varchar(32) NOT NULL DEFAULT 'never_run',
            last_error_summary varchar(512) NULL,
            rate_limit_remaining integer NULL,
            rate_limit_reset_at timestamptz NULL,
            sync_cursor varchar(255) NULL,
            updated_by uuid NULL REFERENCES public.users(id) ON DELETE SET NULL,
            updated_at timestamptz NOT NULL DEFAULT now()
        );

        CREATE INDEX IF NOT EXISTS ix_vuln_sources_key
            ON vulnerability.vulnerability_sources (source_key);
        CREATE INDEX IF NOT EXISTS ix_vuln_sources_enabled
            ON vulnerability.vulnerability_sources (enabled);
        """
    )

    op.execute(
        """
        INSERT INTO vulnerability.vulnerability_sources
            (id, source_key, display_name, enabled, auth_mode, credential_env_var, base_url)
        VALUES
            ('50000000-0000-0000-0000-000000000001', 'nvd', 'NIST NVD CVE API 2.0', true, 'optional_api_key', 'NVD_API_KEY', 'https://services.nvd.nist.gov/rest/json/cves/2.0'),
            ('50000000-0000-0000-0000-000000000002', 'osv', 'Google OSV API', true, 'none', NULL, 'https://api.osv.dev/v1'),
            ('50000000-0000-0000-0000-000000000003', 'epss', 'FIRST EPSS API', true, 'none', NULL, 'https://api.first.org/data/v1/epss'),
            ('50000000-0000-0000-0000-000000000004', 'cisa_kev', 'CISA KEV Catalog', true, 'none', NULL, 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'),
            ('50000000-0000-0000-0000-000000000005', 'github_advisory', 'GitHub Advisory Database', true, 'optional_bearer_token', 'GITHUB_ADVISORY_TOKEN', 'https://api.github.com/advisories'),
            ('50000000-0000-0000-0000-000000000006', 'gitlab_advisory', 'GitLab Advisory Source', false, 'optional_bearer_token', 'GITLAB_ADVISORY_TOKEN', 'https://gitlab.com/api/v4'),
            ('50000000-0000-0000-0000-000000000007', 'csv_import', 'CSV Vulnerability Feed Import', true, 'none', NULL, NULL)
        ON CONFLICT (source_key) DO NOTHING;
        """
    )

    op.execute(
        """
        ALTER TABLE vulnerability.vulnerability_sources ENABLE ROW LEVEL SECURITY;
        ALTER TABLE vulnerability.vulnerability_sources FORCE ROW LEVEL SECURITY;

        CREATE POLICY rls_vulnerability_sources_select ON vulnerability.vulnerability_sources
            FOR SELECT
            USING (app_security.is_admin());
        CREATE POLICY rls_vulnerability_sources_insert ON vulnerability.vulnerability_sources
            FOR INSERT
            WITH CHECK (app_security.is_admin());
        CREATE POLICY rls_vulnerability_sources_update ON vulnerability.vulnerability_sources
            FOR UPDATE
            USING (app_security.is_admin())
            WITH CHECK (app_security.is_admin());
        CREATE POLICY rls_vulnerability_sources_delete ON vulnerability.vulnerability_sources
            FOR DELETE
            USING (app_security.is_admin());

        GRANT SELECT, INSERT, UPDATE, DELETE
            ON vulnerability.vulnerability_sources
            TO zkp_vuln_role;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        REVOKE ALL ON vulnerability.vulnerability_sources FROM zkp_vuln_role;
        DROP POLICY IF EXISTS rls_vulnerability_sources_select ON vulnerability.vulnerability_sources;
        DROP POLICY IF EXISTS rls_vulnerability_sources_insert ON vulnerability.vulnerability_sources;
        DROP POLICY IF EXISTS rls_vulnerability_sources_update ON vulnerability.vulnerability_sources;
        DROP POLICY IF EXISTS rls_vulnerability_sources_delete ON vulnerability.vulnerability_sources;
        DROP TABLE IF EXISTS vulnerability.vulnerability_sources;
        """
    )
