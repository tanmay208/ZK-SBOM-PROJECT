"""Phase 3B-C: eliminate recursive RLS evaluation on public.users.

Revision ID: 021
Revises: 020
Create Date: 2026-12-15

Root cause:
  Migration 019 defined `rls_users_select` on `public.users` calling
  `app_security.is_admin()`, which itself queried `public.users` under
  `FORCE ROW LEVEL SECURITY` as `zkp_security_owner` (NOSUPERUSER NOBYPASSRLS).
  Because PostgreSQL does not guarantee short-circuit evaluation of `OR` branches
  in RLS policies, calling `app_security.authenticate_user_record()` (or any
  `is_admin()` check) recursively re-entered `rls_users_select` and exhausted
  `max_stack_depth`.

Fix:
  Maintain a trigger-synchronized, internal `app_security.active_admins` lookup
  table owned by `zkp_security_owner` (with `PUBLIC` access revoked) and update
  `app_security.is_admin()` to query `app_security.active_admins` instead of
  `public.users`. This structurally eliminates self-referential RLS recursion
  without disabling `FORCE ROW LEVEL SECURITY`, granting `BYPASSRLS`, or relying
  on SQL boolean short-circuiting.
"""

from typing import Sequence, Union

from alembic import op


revision: str = "021"
down_revision: Union[str, None] = "020"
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
        CREATE TABLE IF NOT EXISTS app_security.active_admins (
            user_id uuid PRIMARY KEY
        );
        ALTER TABLE app_security.active_admins OWNER TO zkp_security_owner;
        REVOKE ALL ON TABLE app_security.active_admins FROM PUBLIC;
        """
    )

    op.execute(
        """
        INSERT INTO app_security.active_admins (user_id)
        SELECT id
        FROM public.users
        WHERE role = 'admin'
          AND is_active = true
        ON CONFLICT (user_id) DO NOTHING;

        DELETE FROM app_security.active_admins aa
        WHERE NOT EXISTS (
            SELECT 1
            FROM public.users u
            WHERE u.id = aa.user_id
              AND u.role = 'admin'
              AND u.is_active = true
        );
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.sync_active_admins()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                DELETE FROM app_security.active_admins WHERE user_id = OLD.id;
                RETURN OLD;
            END IF;

            IF NEW.role = 'admin' AND NEW.is_active = true THEN
                INSERT INTO app_security.active_admins (user_id)
                VALUES (NEW.id)
                ON CONFLICT (user_id) DO NOTHING;
            ELSE
                DELETE FROM app_security.active_admins WHERE user_id = NEW.id;
            END IF;
            RETURN NEW;
        END;
        $$;
        ALTER FUNCTION app_security.sync_active_admins() OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.sync_active_admins() FROM PUBLIC;

        DROP TRIGGER IF EXISTS trg_users_sync_active_admins ON public.users;
        CREATE TRIGGER trg_users_sync_active_admins
            AFTER INSERT OR UPDATE OF role, is_active OR DELETE ON public.users
            FOR EACH ROW
            EXECUTE FUNCTION app_security.sync_active_admins();
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION app_security.is_admin()
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, public, app_security
        AS $$
            SELECT EXISTS (
                SELECT 1
                FROM app_security.active_admins aa
                WHERE aa.user_id = app_security.current_user_id()
            );
        $$;
        ALTER FUNCTION app_security.is_admin() OWNER TO zkp_security_owner;
        REVOKE ALL ON FUNCTION app_security.is_admin() FROM PUBLIC;
        """
    )
    roles_sql = ", ".join(RUNTIME_ROLES)
    op.execute(f"GRANT EXECUTE ON FUNCTION app_security.is_admin() TO {roles_sql};")


def downgrade() -> None:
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
    roles_sql = ", ".join(RUNTIME_ROLES)
    op.execute(f"GRANT EXECUTE ON FUNCTION app_security.is_admin() TO {roles_sql};")

    op.execute("DROP TRIGGER IF EXISTS trg_users_sync_active_admins ON public.users;")
    op.execute("DROP FUNCTION IF EXISTS app_security.sync_active_admins();")
    op.execute("DROP TABLE IF EXISTS app_security.active_admins;")
