"""Phase 5 WS3: add vulnerability.vex_statements table with ENABLE + FORCE RLS.

Revision ID: 028
Revises: 027
Create Date: 2026-12-22

Stores CycloneDX VEX and OpenVEX statements separately from authoritative
vulnerability intelligence (vulnerability.snapshot_vulnerabilities) so external
VEX assertions never mutate CVSS, EPSS, KEV, provenance, or frozen SMT roots.

Security model mirrors Migration 022 (vulnerability.snapshot_vulnerabilities):
  - ENABLE + FORCE ROW LEVEL SECURITY
  - SELECT: admin OR authenticated user for approved/frozen snapshots only
  - INSERT/UPDATE/DELETE: admin only
  - Grants: zkp_vuln_role (CRUD), zkp_zkp_api_role & zkp_verification_role (SELECT)
  - zkp_vuln_scheduler_role receives NO access (least privilege).
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision: str = "028"
down_revision: Union[str, None] = "027"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "vex_statements",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "snapshot_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("vulnerability.vulnerability_snapshots.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "snapshot_vulnerability_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("vulnerability.snapshot_vulnerabilities.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("vex_format", sa.String(32), nullable=False),
        sa.Column("document_id", sa.String(255), nullable=False),
        sa.Column("vulnerability_id", sa.String(64), nullable=False),
        sa.Column("product_identifier", sa.String(512), nullable=False),
        sa.Column("original_status", sa.String(64), nullable=False),
        sa.Column("normalized_status", sa.String(32), nullable=False),
        sa.Column("justification", sa.String(64), nullable=True),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("author", sa.String(255), nullable=True),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source_document_sha256", sa.String(64), nullable=False),
        sa.Column("raw_statement_json", sa.Text(), nullable=False),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("public.users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.UniqueConstraint(
            "snapshot_id",
            "vex_format",
            "document_id",
            "vulnerability_id",
            "product_identifier",
            name="uq_vex_statement_dedup",
        ),
        sa.CheckConstraint(
            "vex_format IN ('cyclonedx_vex', 'openvex')",
            name="chk_vex_format",
        ),
        sa.CheckConstraint(
            "normalized_status IN ('not_affected', 'fixed', 'affected', 'under_investigation')",
            name="chk_vex_normalized_status",
        ),
        schema="vulnerability",
    )

    op.create_index("ix_vex_stmt_snapshot_id", "vex_statements", ["snapshot_id"], schema="vulnerability")
    op.create_index(
        "ix_vex_stmt_snapshot_vuln_id",
        "vex_statements",
        ["snapshot_vulnerability_id"],
        schema="vulnerability",
    )
    op.create_index(
        "ix_vex_stmt_vulnerability_id",
        "vex_statements",
        ["vulnerability_id"],
        schema="vulnerability",
    )
    op.create_index(
        "ix_vex_stmt_normalized_status",
        "vex_statements",
        ["normalized_status"],
        schema="vulnerability",
    )

    op.execute(
        """
        ALTER TABLE vulnerability.vex_statements ENABLE ROW LEVEL SECURITY;
        ALTER TABLE vulnerability.vex_statements FORCE ROW LEVEL SECURITY;

        CREATE POLICY rls_vex_statements_select ON vulnerability.vex_statements
            FOR SELECT
            USING (
                app_security.is_admin()
                OR EXISTS (
                    SELECT 1
                    FROM vulnerability.vulnerability_snapshots vs
                    WHERE vs.id = snapshot_id
                      AND vs.status IN ('approved', 'frozen')
                      AND app_security.current_user_id() IS NOT NULL
                )
            );
        CREATE POLICY rls_vex_statements_insert ON vulnerability.vex_statements
            FOR INSERT
            WITH CHECK (app_security.is_admin());
        CREATE POLICY rls_vex_statements_update ON vulnerability.vex_statements
            FOR UPDATE
            USING (app_security.is_admin())
            WITH CHECK (app_security.is_admin());
        CREATE POLICY rls_vex_statements_delete ON vulnerability.vex_statements
            FOR DELETE
            USING (app_security.is_admin());

        GRANT SELECT, INSERT, UPDATE, DELETE
            ON vulnerability.vex_statements
            TO zkp_vuln_role;
        GRANT SELECT
            ON vulnerability.vex_statements
            TO zkp_zkp_api_role, zkp_verification_role;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        REVOKE ALL ON vulnerability.vex_statements FROM zkp_vuln_role, zkp_zkp_api_role, zkp_verification_role;
        DROP POLICY IF EXISTS rls_vex_statements_delete ON vulnerability.vex_statements;
        DROP POLICY IF EXISTS rls_vex_statements_update ON vulnerability.vex_statements;
        DROP POLICY IF EXISTS rls_vex_statements_insert ON vulnerability.vex_statements;
        DROP POLICY IF EXISTS rls_vex_statements_select ON vulnerability.vex_statements;
        """
    )
    op.drop_index("ix_vex_stmt_normalized_status", table_name="vex_statements", schema="vulnerability")
    op.drop_index("ix_vex_stmt_vulnerability_id", table_name="vex_statements", schema="vulnerability")
    op.drop_index("ix_vex_stmt_snapshot_vuln_id", table_name="vex_statements", schema="vulnerability")
    op.drop_index("ix_vex_stmt_snapshot_id", table_name="vex_statements", schema="vulnerability")
    op.drop_table("vex_statements", schema="vulnerability")
