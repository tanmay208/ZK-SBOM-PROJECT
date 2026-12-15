"""Phase 3B-B: durable append-only security audit logging

Revision ID: 020
Revises: 019
Create Date: 2026-12-15

Implements PostgreSQL-backed durable, append-only, tenant-isolated audit logging:
1. public.audit_events table with structured actor, tenant, service, action,
   resource, outcome, correlation_id, source_ip, detail, and allowlisted metadata_json.
2. Append-only immutability trigger (app_security.prevent_audit_mutation) blocking
   UPDATE and DELETE even for privileged callers, plus SELECT/INSERT-only grants.
3. ENABLE + FORCE ROW LEVEL SECURITY on public.audit_events.
4. SECURITY DEFINER helper app_security.record_system_audit_event(...) owned by
   zkp_security_owner for durable unauthenticated / auth-denial / rate-limit events.
"""

from typing import Sequence, Union

from alembic import op


revision: str = "020"
down_revision: Union[str, None] = "019"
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


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE public.audit_events (
            id uuid PRIMARY KEY,
            occurred_at timestamp with time zone NOT NULL DEFAULT pg_catalog.now(),
            actor_user_id uuid NULL,
            tenant_user_id uuid NULL,
            service_name varchar(64) NOT NULL,
            action varchar(128) NOT NULL,
            resource_type varchar(64) NULL,
            resource_id varchar(128) NULL,
            outcome varchar(32) NOT NULL,
            correlation_id varchar(128) NULL,
            source_ip varchar(64) NULL,
            detail text NULL,
            metadata_json jsonb NOT NULL DEFAULT '{}'::jsonb,
            CONSTRAINT chk_audit_events_outcome CHECK (
                outcome IN ('success', 'denied', 'failure', 'error')
            )
        );
        """
    )

    op.execute("CREATE INDEX ix_audit_events_occurred_at ON public.audit_events (occurred_at DESC);")
    op.execute("CREATE INDEX ix_audit_events_tenant_occurred ON public.audit_events (tenant_user_id, occurred_at DESC);")
    op.execute("CREATE INDEX ix_audit_events_actor_occurred ON public.audit_events (actor_user_id, occurred_at DESC);")
    op.execute("CREATE INDEX ix_audit_events_action_outcome ON public.audit_events (action, outcome, occurred_at DESC);")
    op.execute("CREATE INDEX ix_audit_events_correlation ON public.audit_events (correlation_id);")

    # Append-only immutability trigger
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.prevent_audit_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY INVOKER
        SET search_path = pg_catalog, public, app_security
        AS $$
        BEGIN
            RAISE EXCEPTION 'public.audit_events is append-only; % is prohibited', TG_OP;
        END;
        $$;
        ALTER FUNCTION app_security.prevent_audit_mutation() OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.prevent_audit_mutation() FROM PUBLIC;

        CREATE TRIGGER trg_audit_events_immutable
            BEFORE UPDATE OR DELETE ON public.audit_events
            FOR EACH ROW
            EXECUTE FUNCTION app_security.prevent_audit_mutation();
        """
    )

    # RLS on public.audit_events
    op.execute("ALTER TABLE public.audit_events ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE public.audit_events FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY rls_audit_events_select ON public.audit_events
            FOR SELECT
            USING (
                app_security.is_admin()
                OR tenant_user_id = app_security.current_user_id()
                OR actor_user_id = app_security.current_user_id()
            );
        CREATE POLICY rls_audit_events_insert ON public.audit_events
            FOR INSERT
            WITH CHECK (
                CURRENT_USER = 'zkp_security_owner'
                OR (
                    app_security.current_user_id() IS NOT NULL
                    AND (
                        tenant_user_id IS NULL
                        OR tenant_user_id = app_security.current_user_id()
                        OR app_security.is_admin()
                    )
                )
            );
        """
    )

    # Narrowly scoped SECURITY DEFINER helper for unauthenticated / auth-boundary / rate-limit events
    op.execute("GRANT INSERT ON public.audit_events TO zkp_security_owner;")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.record_system_audit_event(
            p_id uuid,
            p_actor_user_id uuid,
            p_tenant_user_id uuid,
            p_service_name varchar,
            p_action varchar,
            p_resource_type varchar,
            p_resource_id varchar,
            p_outcome varchar,
            p_correlation_id varchar,
            p_source_ip varchar,
            p_detail text,
            p_metadata_json jsonb
        )
        RETURNS uuid
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
        DECLARE
            v_outcome varchar(32);
        BEGIN
            v_outcome := COALESCE(NULLIF(pg_catalog.btrim(p_outcome), ''), 'success');
            IF v_outcome NOT IN ('success', 'denied', 'failure', 'error') THEN
                v_outcome := 'error';
            END IF;

            INSERT INTO public.audit_events (
                id,
                actor_user_id,
                tenant_user_id,
                service_name,
                action,
                resource_type,
                resource_id,
                outcome,
                correlation_id,
                source_ip,
                detail,
                metadata_json
            ) VALUES (
                COALESCE(p_id, pg_catalog.gen_random_uuid()),
                p_actor_user_id,
                p_tenant_user_id,
                pg_catalog.left(COALESCE(p_service_name, 'unknown'), 64),
                pg_catalog.left(COALESCE(p_action, 'unknown'), 128),
                pg_catalog.left(p_resource_type, 64),
                pg_catalog.left(p_resource_id, 128),
                v_outcome,
                pg_catalog.left(p_correlation_id, 128),
                pg_catalog.left(p_source_ip, 64),
                p_detail,
                COALESCE(p_metadata_json, '{}'::jsonb)
            );
            RETURN p_id;
        END;
        $$;
        ALTER FUNCTION app_security.record_system_audit_event(
            uuid, uuid, uuid, varchar, varchar, varchar, varchar, varchar, varchar, varchar, text, jsonb
        ) OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.record_system_audit_event(
            uuid, uuid, uuid, varchar, varchar, varchar, varchar, varchar, varchar, varchar, text, jsonb
        ) FROM PUBLIC;
        """
    )

    # Least-privilege grants: SELECT + INSERT only (NO UPDATE, DELETE, TRUNCATE)
    op.execute("REVOKE ALL ON public.audit_events FROM PUBLIC;")
    op.execute("GRANT USAGE ON SCHEMA public TO zkp_zkp_worker_role;")
    for role in RUNTIME_ROLES:
        op.execute(f"GRANT SELECT, INSERT ON public.audit_events TO {role};")
        op.execute(
            "GRANT EXECUTE ON FUNCTION app_security.record_system_audit_event("
            "uuid, uuid, uuid, varchar, varchar, varchar, varchar, varchar, varchar, varchar, text, jsonb"
            f") TO {role};"
        )


def downgrade() -> None:
    for role in RUNTIME_ROLES:
        op.execute(
            "REVOKE ALL ON FUNCTION app_security.record_system_audit_event("
            "uuid, uuid, uuid, varchar, varchar, varchar, varchar, varchar, varchar, varchar, text, jsonb"
            f") FROM {role};"
        )
        op.execute(f"REVOKE ALL ON public.audit_events FROM {role};")
    op.execute("REVOKE USAGE ON SCHEMA public FROM zkp_zkp_worker_role;")
    op.execute("REVOKE ALL ON public.audit_events FROM zkp_security_owner;")

    op.execute(
        "DROP FUNCTION IF EXISTS app_security.record_system_audit_event("
        "uuid, uuid, uuid, varchar, varchar, varchar, varchar, varchar, varchar, varchar, text, jsonb);"
    )
    op.execute("DROP POLICY IF EXISTS rls_audit_events_insert ON public.audit_events;")
    op.execute("DROP POLICY IF EXISTS rls_audit_events_select ON public.audit_events;")
    op.execute("ALTER TABLE public.audit_events NO FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE public.audit_events DISABLE ROW LEVEL SECURITY;")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_events_immutable ON public.audit_events;")
    op.execute("DROP FUNCTION IF EXISTS app_security.prevent_audit_mutation();")
    op.execute("DROP TABLE IF EXISTS public.audit_events;")
