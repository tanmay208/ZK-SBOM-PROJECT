"""Phase 3A: tenant isolation, PostgreSQL RLS, and least-privilege runtime roles

Revision ID: 019
Revises: 018
Create Date: 2026-12-14

Implements database-enforced tenant isolation:
1. Dedicated NOLOGIN security owner role (zkp_security_owner) and app_security schema.
2. Six least-privilege NOSUPERUSER NOBYPASSRLS runtime LOGIN roles:
   - zkp_sbom_role
   - zkp_vuln_role
   - zkp_policy_role
   - zkp_zkp_api_role
   - zkp_zkp_worker_role
   - zkp_verification_role
3. Schema-qualified SECURITY DEFINER / INVOKER helper functions with locked search_path
   and revoked PUBLIC execution.
4. ENABLE + FORCE ROW LEVEL SECURITY across tenant-owned, inherited, shareable,
   and global reference tables, with fail-closed USING / WITH CHECK policies.
5. NOT VALID foreign key on sbom.sbom_uploads(user_id) -> public.users(id) ON DELETE SET NULL
   to enforce referential integrity for all new/updated rows without mutating legacy data.
6. Explicit per-service table/schema grants and lockdown of public.alembic_version.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "019"
down_revision: Union[str, None] = "018"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

RUNTIME_ROLES = (
    "zkp_sbom_role",
    "zkp_vuln_role",
    "zkp_policy_role",
    "zkp_zkp_api_role",
    "zkp_zkp_worker_role",
    "zkp_verification_role",
)

ALL_PROTECTED_TABLES = (
    ("public", "users"),
    ("sbom", "applications"),
    ("sbom", "sbom_uploads"),
    ("sbom", "components"),
    ("zkp", "proof_jobs"),
    ("zkp", "chunk_proof_sets"),
    ("zkp", "segment_proofs"),
    ("vulnerability", "vulnerability_snapshots"),
    ("vulnerability", "vulnerability_records"),
    ("vulnerability", "component_vulnerability_mappings"),
    ("vulnerability", "scan_results"),
    ("policy", "security_policies"),
    ("verification", "verification_requests"),
    ("verification", "verification_certificates"),
    ("verification", "proof_shares"),
)


def upgrade() -> None:
    # ------------------------------------------------------------------
    # 1. Roles (idempotent creation; no hardcoded secrets in migration)
    # ------------------------------------------------------------------
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zkp_security_owner') THEN
                CREATE ROLE zkp_security_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            END IF;
        END
        $$;
        """
    )

    for role in RUNTIME_ROLES:
        op.execute(
            f"""
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN
                    CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                END IF;
            END
            $$;
            """
        )

    # ------------------------------------------------------------------
    # 2. Performance indexes for RLS predicates and Finding 3A-06 FK
    # ------------------------------------------------------------------
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_sbom_uploads_user_id ON sbom.sbom_uploads (user_id);"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_zkp_proof_jobs_user_id ON zkp.proof_jobs (user_id);"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_verification_requests_user_id ON verification.verification_requests (user_id);"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_verification_certificates_req_id ON verification.verification_certificates (verification_request_id);"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_vulnerability_scan_results_sbom_id ON vulnerability.scan_results (sbom_upload_id);"
    )

    # Finding 3A-06: Enforce FK for all new/updated rows without mutating legacy orphan rows
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'fk_sbom_uploads_user_id'
                  AND conrelid = 'sbom.sbom_uploads'::regclass
            ) THEN
                ALTER TABLE sbom.sbom_uploads
                    ADD CONSTRAINT fk_sbom_uploads_user_id
                    FOREIGN KEY (user_id) REFERENCES public.users(id)
                    ON DELETE SET NULL NOT VALID;
            END IF;
        END
        $$;
        """
    )

    # ------------------------------------------------------------------
    # 3. app_security schema & helper functions
    # ------------------------------------------------------------------
    op.execute("CREATE SCHEMA IF NOT EXISTS app_security AUTHORIZATION zkp_security_owner;")
    op.execute("REVOKE ALL ON SCHEMA app_security FROM PUBLIC;")

    # Grants needed by zkp_security_owner (non-superuser NOLOGIN owner)
    op.execute("GRANT USAGE ON SCHEMA public, sbom, verification, zkp TO zkp_security_owner;")
    op.execute(
        "GRANT SELECT ON public.users, sbom.sbom_uploads, sbom.components, verification.verification_certificates, "
        "verification.verification_requests, verification.proof_shares, zkp.proof_jobs TO zkp_security_owner;"
    )

    # Transaction-scoped UUID reader (fail-closed NULL on missing/malformed value)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.current_user_id()
        RETURNS uuid
        LANGUAGE plpgsql
        STABLE
        SECURITY INVOKER
        SET search_path = pg_catalog, public, app_security
        AS $$
        DECLARE
            raw_val text;
        BEGIN
            raw_val := NULLIF(pg_catalog.btrim(pg_catalog.current_setting('app.current_user_id', true)), '');
            IF raw_val IS NULL THEN
                RETURN NULL;
            END IF;
            IF raw_val !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' THEN
                RETURN NULL;
            END IF;
            RETURN raw_val::uuid;
        END;
        $$;
        ALTER FUNCTION app_security.current_user_id() OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.current_user_id() FROM PUBLIC;
        """
    )

    # Trusted DB-backed admin check (never trusts GUCs for role claims)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.is_admin()
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT COALESCE(
                (
                    SELECT true
                    FROM public.users u
                    WHERE u.id = app_security.current_user_id()
                      AND u.role = 'admin'
                      AND u.is_active = true
                    LIMIT 1
                ),
                false
            );
        $$;
        ALTER FUNCTION app_security.is_admin() OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.is_admin() FROM PUBLIC;
        """
    )

    # Non-recursive role lookup for self-update WITH CHECK guard on public.users
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.current_user_db_role()
        RETURNS text
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT u.role::text
            FROM public.users u
            WHERE u.id = app_security.current_user_id()
            LIMIT 1;
        $$;
        ALTER FUNCTION app_security.current_user_db_role() OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.current_user_db_role() FROM PUBLIC;
        """
    )

    # Minimal principal ID lookup for JWT validation in get_current_user()
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.resolve_user_id(p_username text)
        RETURNS uuid
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT u.id
            FROM public.users u
            WHERE u.username = p_username
            LIMIT 1;
        $$;
        ALTER FUNCTION app_security.resolve_user_id(text) OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.resolve_user_id(text) FROM PUBLIC;
        """
    )

    # Auth login/register lookup (granted ONLY to zkp_verification_role)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.authenticate_user_record(p_username text)
        RETURNS TABLE(
            id uuid,
            username varchar,
            hashed_password varchar,
            role varchar,
            is_active boolean
        )
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT u.id, u.username, u.hashed_password, u.role, u.is_active
            FROM public.users u
            WHERE u.username = p_username
            LIMIT 1;
        $$;
        ALTER FUNCTION app_security.authenticate_user_record(text) OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.authenticate_user_record(text) FROM PUBLIC;
        """
    )

    # Public certificate validation helper (granted ONLY to zkp_verification_role)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.validate_public_certificate(p_certificate_id uuid)
        RETURNS TABLE(
            id uuid,
            is_revoked boolean,
            revoked_at timestamp without time zone,
            revoked_reason text,
            certificate_data text,
            request_result varchar
        )
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT vc.id, vc.is_revoked, vc.revoked_at, vc.revoked_reason, vc.certificate_data, vr.result
            FROM verification.verification_certificates vc
            LEFT JOIN verification.verification_requests vr ON vr.id = vc.verification_request_id
            WHERE vc.id = p_certificate_id
            LIMIT 1;
        $$;
        ALTER FUNCTION app_security.validate_public_certificate(uuid) OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.validate_public_certificate(uuid) FROM PUBLIC;
        """
    )

    # Public certificate lookup by verification_request_id (granted ONLY to zkp_verification_role)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.validate_public_certificate_by_request(p_request_id uuid)
        RETURNS TABLE(
            id uuid,
            is_revoked boolean,
            revoked_at timestamp without time zone,
            revoked_reason text,
            certificate_data text,
            request_result varchar
        )
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT vc.id, vc.is_revoked, vc.revoked_at, vc.revoked_reason, vc.certificate_data, vr.result
            FROM verification.verification_certificates vc
            LEFT JOIN verification.verification_requests vr ON vr.id = vc.verification_request_id
            WHERE vc.verification_request_id = p_request_id
            LIMIT 1;
        $$;
        ALTER FUNCTION app_security.validate_public_certificate_by_request(uuid) OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.validate_public_certificate_by_request(uuid) FROM PUBLIC;
        """
    )

    # Worker job owner resolver (granted ONLY to zkp_zkp_worker_role)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.resolve_proof_job_owner(p_job_id uuid)
        RETURNS uuid
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT pj.user_id
            FROM zkp.proof_jobs pj
            WHERE pj.id = p_job_id
            LIMIT 1;
        $$;
        ALTER FUNCTION app_security.resolve_proof_job_owner(uuid) OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.resolve_proof_job_owner(uuid) FROM PUBLIC;
        """
    )

    # Worker recovery job lister (minimal metadata only; granted ONLY to zkp_zkp_worker_role)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.list_recoverable_proof_jobs()
        RETURNS TABLE(
            id uuid,
            user_id uuid,
            status varchar,
            created_at timestamp without time zone
        )
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT pj.id, pj.user_id, pj.status, pj.created_at
            FROM zkp.proof_jobs pj
            WHERE pj.status IN ('pending', 'assembling_witness', 'running')
            ORDER BY pj.created_at ASC;
        $$;
        ALTER FUNCTION app_security.list_recoverable_proof_jobs() OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.list_recoverable_proof_jobs() FROM PUBLIC;
        """
    )

    # Share-visibility helpers (avoids requiring verification.proof_shares SELECT on non-verification roles)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.has_active_share_for_job(p_job_id uuid)
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT COALESCE(
                (
                    SELECT true
                    FROM verification.proof_shares ps
                    WHERE ps.proof_job_id = p_job_id
                      AND ps.is_revoked = false
                      AND (ps.expires_at IS NULL OR ps.expires_at > now())
                      AND (
                          ps.recipient_user_id = app_security.current_user_id()
                          OR (ps.recipient_user_id IS NULL AND app_security.current_user_id() IS NOT NULL)
                      )
                    LIMIT 1
                ),
                false
            );
        $$;
        ALTER FUNCTION app_security.has_active_share_for_job(uuid) OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.has_active_share_for_job(uuid) FROM PUBLIC;

        CREATE OR REPLACE FUNCTION app_security.has_active_share_for_sbom(p_sbom_id uuid)
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT COALESCE(
                (
                    SELECT true
                    FROM verification.proof_shares ps
                    JOIN zkp.proof_jobs pj ON pj.id = ps.proof_job_id
                    WHERE pj.sbom_upload_id = p_sbom_id
                      AND ps.is_revoked = false
                      AND (ps.expires_at IS NULL OR ps.expires_at > now())
                      AND (
                          ps.recipient_user_id = app_security.current_user_id()
                          OR (ps.recipient_user_id IS NULL AND app_security.current_user_id() IS NOT NULL)
                      )
                    LIMIT 1
                ),
                false
            );
        $$;
        ALTER FUNCTION app_security.has_active_share_for_sbom(uuid) OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.has_active_share_for_sbom(uuid) FROM PUBLIC;

        CREATE OR REPLACE FUNCTION app_security.has_active_share_for_app(p_app_id uuid)
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT COALESCE(
                (
                    SELECT true
                    FROM verification.proof_shares ps
                    JOIN zkp.proof_jobs pj ON pj.id = ps.proof_job_id
                    JOIN sbom.sbom_uploads su ON su.id = pj.sbom_upload_id
                    WHERE su.application_id = p_app_id
                      AND ps.is_revoked = false
                      AND (ps.expires_at IS NULL OR ps.expires_at > now())
                      AND (
                          ps.recipient_user_id = app_security.current_user_id()
                          OR (ps.recipient_user_id IS NULL AND app_security.current_user_id() IS NOT NULL)
                      )
                    LIMIT 1
                ),
                false
            );
        $$;
        ALTER FUNCTION app_security.has_active_share_for_app(uuid) OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.has_active_share_for_app(uuid) FROM PUBLIC;

        CREATE OR REPLACE FUNCTION app_security.list_authorized_sbom_ecosystems(
            p_sbom_id uuid,
            p_proof_job_id uuid DEFAULT NULL
        )
        RETURNS TABLE(
            authorized boolean,
            ecosystem text
        )
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
        DECLARE
            v_uid uuid;
            v_is_auth boolean := false;
        BEGIN
            v_uid := app_security.current_user_id();
            IF v_uid IS NULL OR p_sbom_id IS NULL THEN
                RETURN;
            END IF;

            IF app_security.is_admin() THEN
                v_is_auth := true;
            ELSIF EXISTS (
                SELECT 1
                FROM sbom.sbom_uploads su
                WHERE su.id = p_sbom_id
                  AND su.user_id = v_uid
            ) THEN
                v_is_auth := true;
            ELSIF p_proof_job_id IS NOT NULL AND EXISTS (
                SELECT 1
                FROM zkp.proof_jobs pj
                JOIN verification.proof_shares ps ON ps.proof_job_id = pj.id
                WHERE pj.id = p_proof_job_id
                  AND pj.sbom_upload_id = p_sbom_id
                  AND ps.is_revoked = false
                  AND (ps.expires_at IS NULL OR ps.expires_at > pg_catalog.now())
                  AND (
                      ps.recipient_user_id = v_uid
                      OR ps.recipient_user_id IS NULL
                  )
            ) THEN
                v_is_auth := true;
            END IF;

            IF NOT v_is_auth THEN
                RETURN;
            END IF;

            RETURN QUERY
            SELECT DISTINCT
                true AS authorized,
                CASE
                    WHEN COALESCE(NULLIF(c.purl_canonical, ''), NULLIF(c.purl, '')) ~ '^[^:]+:[^/]+/' THEN
                        pg_catalog.lower(
                            pg_catalog.split_part(
                                pg_catalog.split_part(
                                    COALESCE(NULLIF(c.purl_canonical, ''), NULLIF(c.purl, '')),
                                    ':',
                                    2
                                ),
                                '/',
                                1
                            )
                        )
                    ELSE '__missing_purl__'
                END AS ecosystem
            FROM sbom.components c
            WHERE c.sbom_upload_id = p_sbom_id;

            IF NOT FOUND THEN
                RETURN QUERY SELECT true AS authorized, NULL::text AS ecosystem;
            END IF;
        END;
        $$;
        ALTER FUNCTION app_security.list_authorized_sbom_ecosystems(uuid, uuid) OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.list_authorized_sbom_ecosystems(uuid, uuid) FROM PUBLIC;
        """
    )

    # ------------------------------------------------------------------
    # 4. Enable + Force RLS and create policies on all 15 app tables
    # ------------------------------------------------------------------
    for schema, table in ALL_PROTECTED_TABLES:
        op.execute(f"ALTER TABLE {schema}.{table} ENABLE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {schema}.{table} FORCE ROW LEVEL SECURITY;")

    # public.users
    op.execute(
        """
        CREATE POLICY rls_users_select ON public.users
            FOR SELECT
            USING (
                id = app_security.current_user_id()
                OR app_security.is_admin()
                OR CURRENT_USER = 'zkp_security_owner'
            );
        CREATE POLICY rls_users_insert ON public.users
            FOR INSERT
            WITH CHECK (
                role = 'buyer'
                OR app_security.is_admin()
            );
        CREATE POLICY rls_users_update ON public.users
            FOR UPDATE
            USING (
                id = app_security.current_user_id()
                OR app_security.is_admin()
            )
            WITH CHECK (
                app_security.is_admin()
                OR (
                    id = app_security.current_user_id()
                    AND role = app_security.current_user_db_role()
                )
            );
        CREATE POLICY rls_users_delete ON public.users
            FOR DELETE
            USING (app_security.is_admin());
        """
    )

    # sbom.applications
    op.execute(
        """
        CREATE POLICY rls_applications_select ON sbom.applications
            FOR SELECT
            USING (
                user_id = app_security.current_user_id()
                OR app_security.is_admin()
                OR app_security.has_active_share_for_app(id)
            );
        CREATE POLICY rls_applications_insert ON sbom.applications
            FOR INSERT
            WITH CHECK (user_id = app_security.current_user_id());
        CREATE POLICY rls_applications_update ON sbom.applications
            FOR UPDATE
            USING (user_id = app_security.current_user_id() OR app_security.is_admin())
            WITH CHECK (user_id = app_security.current_user_id() OR app_security.is_admin());
        CREATE POLICY rls_applications_delete ON sbom.applications
            FOR DELETE
            USING (user_id = app_security.current_user_id() OR app_security.is_admin());
        """
    )

    # sbom.sbom_uploads
    op.execute(
        """
        CREATE POLICY rls_sbom_uploads_select ON sbom.sbom_uploads
            FOR SELECT
            USING (
                user_id = app_security.current_user_id()
                OR app_security.is_admin()
                OR CURRENT_USER = 'zkp_security_owner'
                OR app_security.has_active_share_for_sbom(id)
            );
        CREATE POLICY rls_sbom_uploads_insert ON sbom.sbom_uploads
            FOR INSERT
            WITH CHECK (
                user_id = app_security.current_user_id()
                AND EXISTS (
                    SELECT 1 FROM sbom.applications a
                    WHERE a.id = application_id
                      AND a.user_id = app_security.current_user_id()
                )
            );
        CREATE POLICY rls_sbom_uploads_update ON sbom.sbom_uploads
            FOR UPDATE
            USING (user_id = app_security.current_user_id() OR app_security.is_admin())
            WITH CHECK (user_id = app_security.current_user_id() OR app_security.is_admin());
        CREATE POLICY rls_sbom_uploads_delete ON sbom.sbom_uploads
            FOR DELETE
            USING (user_id = app_security.current_user_id() OR app_security.is_admin());
        """
    )

    # sbom.components (inherited from sbom.sbom_uploads)
    op.execute(
        """
        CREATE POLICY rls_components_select ON sbom.components
            FOR SELECT
            USING (
                CURRENT_USER = 'zkp_security_owner'
                OR EXISTS (
                    SELECT 1 FROM sbom.sbom_uploads s
                    WHERE s.id = sbom_upload_id
                      AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            );
        CREATE POLICY rls_components_insert ON sbom.components
            FOR INSERT
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM sbom.sbom_uploads s
                    WHERE s.id = sbom_upload_id
                      AND s.user_id = app_security.current_user_id()
                )
            );
        CREATE POLICY rls_components_update ON sbom.components
            FOR UPDATE
            USING (
                EXISTS (
                    SELECT 1 FROM sbom.sbom_uploads s
                    WHERE s.id = sbom_upload_id
                      AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            )
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM sbom.sbom_uploads s
                    WHERE s.id = sbom_upload_id
                      AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            );
        CREATE POLICY rls_components_delete ON sbom.components
            FOR DELETE
            USING (
                EXISTS (
                    SELECT 1 FROM sbom.sbom_uploads s
                    WHERE s.id = sbom_upload_id
                      AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            );
        """
    )

    # zkp.proof_jobs
    op.execute(
        """
        CREATE POLICY rls_proof_jobs_select ON zkp.proof_jobs
            FOR SELECT
            USING (
                user_id = app_security.current_user_id()
                OR app_security.is_admin()
                OR CURRENT_USER = 'zkp_security_owner'
                OR app_security.has_active_share_for_job(id)
            );
        CREATE POLICY rls_proof_jobs_insert ON zkp.proof_jobs
            FOR INSERT
            WITH CHECK (
                user_id = app_security.current_user_id()
                AND EXISTS (
                    SELECT 1 FROM sbom.sbom_uploads s
                    WHERE s.id = sbom_upload_id
                      AND s.user_id = app_security.current_user_id()
                )
            );
        CREATE POLICY rls_proof_jobs_update ON zkp.proof_jobs
            FOR UPDATE
            USING (user_id = app_security.current_user_id() OR app_security.is_admin())
            WITH CHECK (user_id = app_security.current_user_id() OR app_security.is_admin());
        CREATE POLICY rls_proof_jobs_delete ON zkp.proof_jobs
            FOR DELETE
            USING (user_id = app_security.current_user_id() OR app_security.is_admin());
        """
    )

    # zkp.chunk_proof_sets (inherited from zkp.proof_jobs)
    op.execute(
        """
        CREATE POLICY rls_chunk_proof_sets_select ON zkp.chunk_proof_sets
            FOR SELECT
            USING (
                EXISTS (
                    SELECT 1 FROM zkp.proof_jobs j
                    WHERE j.id = proof_job_id
                )
            );
        CREATE POLICY rls_chunk_proof_sets_insert ON zkp.chunk_proof_sets
            FOR INSERT
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM zkp.proof_jobs j
                    WHERE j.id = proof_job_id
                      AND j.user_id = app_security.current_user_id()
                )
            );
        CREATE POLICY rls_chunk_proof_sets_update ON zkp.chunk_proof_sets
            FOR UPDATE
            USING (
                EXISTS (
                    SELECT 1 FROM zkp.proof_jobs j
                    WHERE j.id = proof_job_id
                      AND (j.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            )
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM zkp.proof_jobs j
                    WHERE j.id = proof_job_id
                      AND (j.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            );
        CREATE POLICY rls_chunk_proof_sets_delete ON zkp.chunk_proof_sets
            FOR DELETE
            USING (
                EXISTS (
                    SELECT 1 FROM zkp.proof_jobs j
                    WHERE j.id = proof_job_id
                      AND (j.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            );
        """
    )

    # zkp.segment_proofs (inherited from zkp.chunk_proof_sets -> zkp.proof_jobs)
    op.execute(
        """
        CREATE POLICY rls_segment_proofs_select ON zkp.segment_proofs
            FOR SELECT
            USING (
                EXISTS (
                    SELECT 1 FROM zkp.chunk_proof_sets c
                    WHERE c.id = chunk_id
                )
            );
        CREATE POLICY rls_segment_proofs_insert ON zkp.segment_proofs
            FOR INSERT
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM zkp.chunk_proof_sets c
                    JOIN zkp.proof_jobs j ON j.id = c.proof_job_id
                    WHERE c.id = chunk_id
                      AND j.user_id = app_security.current_user_id()
                )
            );
        CREATE POLICY rls_segment_proofs_update ON zkp.segment_proofs
            FOR UPDATE
            USING (
                EXISTS (
                    SELECT 1 FROM zkp.chunk_proof_sets c
                    JOIN zkp.proof_jobs j ON j.id = c.proof_job_id
                    WHERE c.id = chunk_id
                      AND (j.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            )
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM zkp.chunk_proof_sets c
                    JOIN zkp.proof_jobs j ON j.id = c.proof_job_id
                    WHERE c.id = chunk_id
                      AND (j.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            );
        CREATE POLICY rls_segment_proofs_delete ON zkp.segment_proofs
            FOR DELETE
            USING (
                EXISTS (
                    SELECT 1 FROM zkp.chunk_proof_sets c
                    JOIN zkp.proof_jobs j ON j.id = c.proof_job_id
                    WHERE c.id = chunk_id
                      AND (j.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            );
        """
    )

    # vulnerability.scan_results (inherited from sbom.sbom_uploads)
    op.execute(
        """
        CREATE POLICY rls_scan_results_select ON vulnerability.scan_results
            FOR SELECT
            USING (
                EXISTS (
                    SELECT 1 FROM sbom.sbom_uploads s
                    WHERE s.id = sbom_upload_id
                      AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            );
        CREATE POLICY rls_scan_results_insert ON vulnerability.scan_results
            FOR INSERT
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM sbom.sbom_uploads s
                    WHERE s.id = sbom_upload_id
                      AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            );
        CREATE POLICY rls_scan_results_update ON vulnerability.scan_results
            FOR UPDATE
            USING (
                EXISTS (
                    SELECT 1 FROM sbom.sbom_uploads s
                    WHERE s.id = sbom_upload_id
                      AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            )
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM sbom.sbom_uploads s
                    WHERE s.id = sbom_upload_id
                      AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            );
        CREATE POLICY rls_scan_results_delete ON vulnerability.scan_results
            FOR DELETE
            USING (
                EXISTS (
                    SELECT 1 FROM sbom.sbom_uploads s
                    WHERE s.id = sbom_upload_id
                      AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                )
            );
        """
    )

    # Global reference tables: authenticated read, admin-only write
    for schema, table in (
        ("vulnerability", "vulnerability_snapshots"),
        ("vulnerability", "vulnerability_records"),
        ("vulnerability", "component_vulnerability_mappings"),
        ("policy", "security_policies"),
    ):
        op.execute(
            f"""
            CREATE POLICY rls_{table}_select ON {schema}.{table}
                FOR SELECT
                USING (app_security.current_user_id() IS NOT NULL);
            CREATE POLICY rls_{table}_insert ON {schema}.{table}
                FOR INSERT
                WITH CHECK (app_security.is_admin());
            CREATE POLICY rls_{table}_update ON {schema}.{table}
                FOR UPDATE
                USING (app_security.is_admin())
                WITH CHECK (app_security.is_admin());
            CREATE POLICY rls_{table}_delete ON {schema}.{table}
                FOR DELETE
                USING (app_security.is_admin());
            """
        )

    # verification.proof_shares
    op.execute(
        """
        CREATE POLICY rls_proof_shares_select ON verification.proof_shares
            FOR SELECT
            USING (
                vendor_id = app_security.current_user_id()
                OR app_security.is_admin()
                OR (
                    is_revoked = false
                    AND (expires_at IS NULL OR expires_at > now())
                    AND (
                        recipient_user_id = app_security.current_user_id()
                        OR (recipient_user_id IS NULL AND app_security.current_user_id() IS NOT NULL)
                    )
                )
            );
        CREATE POLICY rls_proof_shares_insert ON verification.proof_shares
            FOR INSERT
            WITH CHECK (
                vendor_id = app_security.current_user_id()
                AND EXISTS (
                    SELECT 1 FROM zkp.proof_jobs j
                    WHERE j.id = proof_job_id
                      AND j.user_id = app_security.current_user_id()
                )
            );
        CREATE POLICY rls_proof_shares_update ON verification.proof_shares
            FOR UPDATE
            USING (vendor_id = app_security.current_user_id() OR app_security.is_admin())
            WITH CHECK (vendor_id = app_security.current_user_id() OR app_security.is_admin());
        CREATE POLICY rls_proof_shares_delete ON verification.proof_shares
            FOR DELETE
            USING (vendor_id = app_security.current_user_id() OR app_security.is_admin());
        """
    )

    # verification.verification_requests
    op.execute(
        """
        CREATE POLICY rls_verification_requests_select ON verification.verification_requests
            FOR SELECT
            USING (
                user_id = app_security.current_user_id()
                OR app_security.is_admin()
                OR CURRENT_USER = 'zkp_security_owner'
                OR EXISTS (
                    SELECT 1 FROM zkp.proof_jobs j
                    WHERE j.id = proof_job_id
                      AND j.user_id = app_security.current_user_id()
                )
            );
        CREATE POLICY rls_verification_requests_insert ON verification.verification_requests
            FOR INSERT
            WITH CHECK (user_id = app_security.current_user_id());
        CREATE POLICY rls_verification_requests_update ON verification.verification_requests
            FOR UPDATE
            USING (user_id = app_security.current_user_id() OR app_security.is_admin())
            WITH CHECK (user_id = app_security.current_user_id() OR app_security.is_admin());
        CREATE POLICY rls_verification_requests_delete ON verification.verification_requests
            FOR DELETE
            USING (user_id = app_security.current_user_id() OR app_security.is_admin());
        """
    )

    # verification.verification_certificates (inherited from verification_requests)
    op.execute(
        """
        CREATE POLICY rls_verification_certificates_select ON verification.verification_certificates
            FOR SELECT
            USING (
                app_security.is_admin()
                OR CURRENT_USER = 'zkp_security_owner'
                OR EXISTS (
                    SELECT 1
                    FROM verification.verification_requests vr
                    LEFT JOIN zkp.proof_jobs j ON j.id = vr.proof_job_id
                    WHERE vr.id = verification_request_id
                      AND (
                          vr.user_id = app_security.current_user_id()
                          OR j.user_id = app_security.current_user_id()
                      )
                )
            );
        CREATE POLICY rls_verification_certificates_insert ON verification.verification_certificates
            FOR INSERT
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM verification.verification_requests vr
                    WHERE vr.id = verification_request_id
                      AND vr.user_id = app_security.current_user_id()
                )
            );
        CREATE POLICY rls_verification_certificates_update ON verification.verification_certificates
            FOR UPDATE
            USING (
                app_security.is_admin()
                OR EXISTS (
                    SELECT 1
                    FROM verification.verification_requests vr
                    LEFT JOIN zkp.proof_jobs j ON j.id = vr.proof_job_id
                    WHERE vr.id = verification_request_id
                      AND (
                          vr.user_id = app_security.current_user_id()
                          OR j.user_id = app_security.current_user_id()
                      )
                )
            )
            WITH CHECK (
                app_security.is_admin()
                OR EXISTS (
                    SELECT 1
                    FROM verification.verification_requests vr
                    LEFT JOIN zkp.proof_jobs j ON j.id = vr.proof_job_id
                    WHERE vr.id = verification_request_id
                      AND (
                          vr.user_id = app_security.current_user_id()
                          OR j.user_id = app_security.current_user_id()
                      )
                )
            );
        CREATE POLICY rls_verification_certificates_delete ON verification.verification_certificates
            FOR DELETE
            USING (app_security.is_admin());
        """
    )

    # ------------------------------------------------------------------
    # 5. Lock down PUBLIC defaults & grant least-privilege per runtime role
    # ------------------------------------------------------------------
    op.execute("REVOKE ALL ON public.alembic_version FROM PUBLIC;")
    for role in RUNTIME_ROLES:
        op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public, sbom, vulnerability, policy, zkp, verification FROM {role};")
        op.execute(f"REVOKE ALL ON SCHEMA public, sbom, vulnerability, policy, zkp, verification FROM {role};")

    # Common helper execution for API roles
    for api_role in (
        "zkp_sbom_role",
        "zkp_vuln_role",
        "zkp_policy_role",
        "zkp_zkp_api_role",
        "zkp_verification_role",
    ):
        op.execute(f"GRANT USAGE ON SCHEMA public, app_security TO {api_role};")
        op.execute(f"GRANT EXECUTE ON FUNCTION app_security.current_user_id() TO {api_role};")
        op.execute(f"GRANT EXECUTE ON FUNCTION app_security.is_admin() TO {api_role};")
        op.execute(f"GRANT EXECUTE ON FUNCTION app_security.resolve_user_id(text) TO {api_role};")
        op.execute(f"GRANT EXECUTE ON FUNCTION app_security.has_active_share_for_job(uuid) TO {api_role};")
        op.execute(f"GRANT EXECUTE ON FUNCTION app_security.has_active_share_for_sbom(uuid) TO {api_role};")
        op.execute(f"GRANT EXECUTE ON FUNCTION app_security.has_active_share_for_app(uuid) TO {api_role};")
        op.execute(f"GRANT SELECT ON public.users TO {api_role};")

    # 5a. zkp_sbom_role
    op.execute("GRANT USAGE ON SCHEMA sbom TO zkp_sbom_role;")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON sbom.applications, sbom.sbom_uploads, sbom.components TO zkp_sbom_role;")

    # 5b. zkp_vuln_role
    op.execute("GRANT USAGE ON SCHEMA vulnerability, sbom, policy TO zkp_vuln_role;")
    op.execute("GRANT SELECT, INSERT, UPDATE ON vulnerability.vulnerability_snapshots, vulnerability.scan_results TO zkp_vuln_role;")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON vulnerability.vulnerability_records, vulnerability.component_vulnerability_mappings TO zkp_vuln_role;")
    op.execute("GRANT SELECT ON sbom.sbom_uploads, sbom.components, policy.security_policies TO zkp_vuln_role;")

    # 5c. zkp_policy_role
    op.execute("GRANT USAGE ON SCHEMA policy TO zkp_policy_role;")
    op.execute("GRANT SELECT, INSERT, UPDATE ON policy.security_policies TO zkp_policy_role;")

    # 5d. zkp_zkp_api_role
    op.execute("GRANT USAGE ON SCHEMA zkp, sbom, vulnerability, policy TO zkp_zkp_api_role;")
    op.execute("GRANT SELECT, INSERT, UPDATE ON zkp.proof_jobs TO zkp_zkp_api_role;")
    op.execute("GRANT SELECT ON zkp.chunk_proof_sets, zkp.segment_proofs TO zkp_zkp_api_role;")
    op.execute("GRANT SELECT ON sbom.sbom_uploads, vulnerability.vulnerability_snapshots, policy.security_policies TO zkp_zkp_api_role;")

    # 5e. zkp_zkp_worker_role (NO access to public.users, verification.*, or alembic_version)
    op.execute("GRANT USAGE ON SCHEMA zkp, sbom, vulnerability, policy, app_security TO zkp_zkp_worker_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.current_user_id() TO zkp_zkp_worker_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.is_admin() TO zkp_zkp_worker_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.resolve_proof_job_owner(uuid) TO zkp_zkp_worker_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.list_recoverable_proof_jobs() TO zkp_zkp_worker_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.has_active_share_for_job(uuid) TO zkp_zkp_worker_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.has_active_share_for_sbom(uuid) TO zkp_zkp_worker_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.has_active_share_for_app(uuid) TO zkp_zkp_worker_role;")
    op.execute("GRANT SELECT, UPDATE ON zkp.proof_jobs TO zkp_zkp_worker_role;")
    op.execute("GRANT SELECT, INSERT, UPDATE ON zkp.chunk_proof_sets, zkp.segment_proofs TO zkp_zkp_worker_role;")
    op.execute("GRANT SELECT ON sbom.sbom_uploads, sbom.components TO zkp_zkp_worker_role;")
    op.execute("GRANT SELECT ON vulnerability.vulnerability_snapshots, vulnerability.vulnerability_records, vulnerability.component_vulnerability_mappings TO zkp_zkp_worker_role;")
    op.execute("GRANT SELECT, INSERT, UPDATE ON vulnerability.scan_results TO zkp_zkp_worker_role;")
    op.execute("GRANT SELECT ON policy.security_policies TO zkp_zkp_worker_role;")

    # 5f. zkp_verification_role
    op.execute("GRANT USAGE ON SCHEMA verification, zkp, sbom, vulnerability, policy TO zkp_verification_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.current_user_db_role() TO zkp_verification_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.authenticate_user_record(text) TO zkp_verification_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.validate_public_certificate(uuid) TO zkp_verification_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.validate_public_certificate_by_request(uuid) TO zkp_verification_role;")
    op.execute("GRANT EXECUTE ON FUNCTION app_security.list_authorized_sbom_ecosystems(uuid, uuid) TO zkp_verification_role;")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON public.users TO zkp_verification_role;")
    op.execute("GRANT SELECT, INSERT, UPDATE ON verification.verification_requests, verification.verification_certificates TO zkp_verification_role;")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON verification.proof_shares TO zkp_verification_role;")
    op.execute("GRANT SELECT ON zkp.proof_jobs, zkp.chunk_proof_sets, zkp.segment_proofs TO zkp_verification_role;")
    op.execute("GRANT SELECT ON sbom.applications, sbom.sbom_uploads, sbom.components TO zkp_verification_role;")
    op.execute("GRANT SELECT ON vulnerability.vulnerability_snapshots, vulnerability.vulnerability_records, vulnerability.component_vulnerability_mappings TO zkp_verification_role;")
    op.execute("GRANT SELECT ON policy.security_policies TO zkp_verification_role;")


def downgrade() -> None:
    # Revoke runtime role privileges
    for role in RUNTIME_ROLES:
        op.execute(f"REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app_security FROM {role};")
        op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public, sbom, vulnerability, policy, zkp, verification FROM {role};")
        op.execute(f"REVOKE ALL ON SCHEMA public, sbom, vulnerability, policy, zkp, verification, app_security FROM {role};")

    # Drop all RLS policies and disable RLS
    policy_names = {
        ("public", "users"): ("rls_users_select", "rls_users_insert", "rls_users_update", "rls_users_delete"),
        ("sbom", "applications"): ("rls_applications_select", "rls_applications_insert", "rls_applications_update", "rls_applications_delete"),
        ("sbom", "sbom_uploads"): ("rls_sbom_uploads_select", "rls_sbom_uploads_insert", "rls_sbom_uploads_update", "rls_sbom_uploads_delete"),
        ("sbom", "components"): ("rls_components_select", "rls_components_insert", "rls_components_update", "rls_components_delete"),
        ("zkp", "proof_jobs"): ("rls_proof_jobs_select", "rls_proof_jobs_insert", "rls_proof_jobs_update", "rls_proof_jobs_delete"),
        ("zkp", "chunk_proof_sets"): ("rls_chunk_proof_sets_select", "rls_chunk_proof_sets_insert", "rls_chunk_proof_sets_update", "rls_chunk_proof_sets_delete"),
        ("zkp", "segment_proofs"): ("rls_segment_proofs_select", "rls_segment_proofs_insert", "rls_segment_proofs_update", "rls_segment_proofs_delete"),
        ("vulnerability", "scan_results"): ("rls_scan_results_select", "rls_scan_results_insert", "rls_scan_results_update", "rls_scan_results_delete"),
        ("vulnerability", "vulnerability_snapshots"): ("rls_vulnerability_snapshots_select", "rls_vulnerability_snapshots_insert", "rls_vulnerability_snapshots_update", "rls_vulnerability_snapshots_delete"),
        ("vulnerability", "vulnerability_records"): ("rls_vulnerability_records_select", "rls_vulnerability_records_insert", "rls_vulnerability_records_update", "rls_vulnerability_records_delete"),
        ("vulnerability", "component_vulnerability_mappings"): ("rls_component_vulnerability_mappings_select", "rls_component_vulnerability_mappings_insert", "rls_component_vulnerability_mappings_update", "rls_component_vulnerability_mappings_delete"),
        ("policy", "security_policies"): ("rls_security_policies_select", "rls_security_policies_insert", "rls_security_policies_update", "rls_security_policies_delete"),
        ("verification", "proof_shares"): ("rls_proof_shares_select", "rls_proof_shares_insert", "rls_proof_shares_update", "rls_proof_shares_delete"),
        ("verification", "verification_requests"): ("rls_verification_requests_select", "rls_verification_requests_insert", "rls_verification_requests_update", "rls_verification_requests_delete"),
        ("verification", "verification_certificates"): ("rls_verification_certificates_select", "rls_verification_certificates_insert", "rls_verification_certificates_update", "rls_verification_certificates_delete"),
    }

    for (schema, table), policies in policy_names.items():
        for pname in policies:
            op.execute(f"DROP POLICY IF EXISTS {pname} ON {schema}.{table};")
        op.execute(f"ALTER TABLE {schema}.{table} NO FORCE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {schema}.{table} DISABLE ROW LEVEL SECURITY;")

    # Revoke security owner grants and drop app_security schema
    op.execute(
        "REVOKE SELECT ON public.users, sbom.sbom_uploads, sbom.components, verification.verification_certificates, "
        "verification.verification_requests, verification.proof_shares, zkp.proof_jobs FROM zkp_security_owner;"
    )
    op.execute("REVOKE USAGE ON SCHEMA public, sbom, verification, zkp FROM zkp_security_owner;")
    op.execute("DROP SCHEMA IF EXISTS app_security CASCADE;")

    # Drop FK and indexes added in 019
    op.execute("ALTER TABLE sbom.sbom_uploads DROP CONSTRAINT IF EXISTS fk_sbom_uploads_user_id;")
    op.execute("DROP INDEX IF EXISTS verification.ix_verification_certificates_req_id;")
    op.execute("DROP INDEX IF EXISTS vulnerability.ix_vulnerability_scan_results_sbom_id;")
    op.execute("DROP INDEX IF EXISTS verification.ix_verification_requests_user_id;")
    op.execute("DROP INDEX IF EXISTS zkp.ix_zkp_proof_jobs_user_id;")
    op.execute("DROP INDEX IF EXISTS sbom.ix_sbom_uploads_user_id;")

    # Drop roles created by 019
    for role in RUNTIME_ROLES:
        op.execute(f"DROP ROLE IF EXISTS {role};")
    op.execute("DROP ROLE IF EXISTS zkp_security_owner;")
