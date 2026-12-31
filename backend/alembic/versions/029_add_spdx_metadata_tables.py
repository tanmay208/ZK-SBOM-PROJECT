"""MFAP-01-ENV-07: add SPDX metadata tables with ENABLE + FORCE RLS.

Revision ID: 029
Revises: 028
Create Date: 2026-12-26

Strictly additive migration supporting non-lossy persistence of SPDX 2.2 / 2.3
metadata produced by ``sbom_service.app.services.spdx_parser`` without altering
existing CycloneDX rows, SBOM_ROOT semantics, or V1/V2 cryptographic contracts:

  - Adds UNIQUE (id, sbom_upload_id) on sbom.components to back a composite FK
    preventing cross-upload component metadata attachment.
  - Creates sbom.spdx_document_metadata (1:1 with sbom.sbom_uploads).
  - Creates sbom.spdx_package_metadata (1:1 with sbom.components, composite FK).
  - Creates sbom.spdx_relationships (N:1 with sbom.sbom_uploads, ordered).

Security model mirrors Migration 019 (sbom.components):
  - ENABLE + FORCE ROW LEVEL SECURITY on all three tables.
  - SELECT / UPDATE / DELETE: upload owner OR admin.
  - INSERT: upload owner only.
  - Grants: zkp_sbom_role (SELECT, INSERT, UPDATE, DELETE) only.
  - Zero grants to PUBLIC, anon, authenticated, service_role, or other zkp_* roles.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision: str = "029"
down_revision: Union[str, None] = "028"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Support composite FK preventing cross-upload component references
    op.create_unique_constraint(
        "uq_sbom_components_id_upload",
        "components",
        ["id", "sbom_upload_id"],
        schema="sbom",
    )

    op.create_table(
        "spdx_document_metadata",
        sa.Column(
            "sbom_upload_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("sbom.sbom_uploads.id", ondelete="CASCADE"),
            primary_key=True,
            nullable=False,
        ),
        sa.Column("spdx_version", sa.String(16), nullable=False),
        sa.Column("document_spdx_id", sa.String(255), nullable=False),
        sa.Column("document_name", sa.String(512), nullable=False),
        sa.Column("document_namespace", sa.String(1024), nullable=True),
        sa.Column("source_document_sha256", sa.CHAR(64), nullable=False),
        sa.Column(
            "unsupported_fields",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "spdx_version IN ('SPDX-2.2', 'SPDX-2.3')",
            name="chk_spdx_doc_meta_version",
        ),
        sa.CheckConstraint(
            "source_document_sha256 ~ '^[0-9a-f]{64}$'",
            name="chk_spdx_doc_meta_sha256_hex",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(unsupported_fields) = 'array' AND jsonb_array_length(unsupported_fields) <= 500",
            name="chk_spdx_doc_meta_unsupported_bounded",
        ),
        schema="sbom",
    )
    op.create_index(
        "ix_spdx_doc_meta_sha256",
        "spdx_document_metadata",
        ["source_document_sha256"],
        schema="sbom",
    )

    op.create_table(
        "spdx_package_metadata",
        sa.Column("component_id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "sbom_upload_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("sbom.sbom_uploads.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("spdx_id", sa.String(255), nullable=False),
        sa.Column("purpose", sa.String(64), nullable=True),
        sa.Column("supplier", sa.String(512), nullable=True),
        sa.Column("license_concluded", sa.String(512), nullable=True),
        sa.Column("license_declared", sa.String(512), nullable=True),
        sa.Column(
            "checksums",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.ForeignKeyConstraint(
            ["component_id", "sbom_upload_id"],
            ["sbom.components.id", "sbom.components.sbom_upload_id"],
            name="fk_spdx_pkg_meta_component_upload",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "sbom_upload_id",
            "spdx_id",
            name="uq_spdx_pkg_meta_upload_spdx_id",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(checksums) = 'array' AND jsonb_array_length(checksums) <= 32",
            name="chk_spdx_pkg_meta_checksums_bounded",
        ),
        schema="sbom",
    )
    op.create_index(
        "ix_spdx_pkg_meta_upload_id",
        "spdx_package_metadata",
        ["sbom_upload_id"],
        schema="sbom",
    )

    op.create_table(
        "spdx_relationships",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "sbom_upload_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("sbom.sbom_uploads.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("spdx_element_id", sa.String(255), nullable=False),
        sa.Column("relationship_type", sa.String(64), nullable=False),
        sa.Column("related_spdx_element", sa.String(255), nullable=False),
        sa.CheckConstraint("position >= 0", name="chk_spdx_rel_position_nonneg"),
        sa.UniqueConstraint(
            "sbom_upload_id",
            "position",
            name="uq_spdx_rel_upload_position",
        ),
        schema="sbom",
    )
    op.create_index(
        "ix_spdx_rel_upload_id",
        "spdx_relationships",
        ["sbom_upload_id"],
        schema="sbom",
    )

    # ENABLE + FORCE RLS and least-privilege grants mirroring sbom.components
    for tbl in ("spdx_document_metadata", "spdx_package_metadata", "spdx_relationships"):
        op.execute(
            f"""
            ALTER TABLE sbom.{tbl} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE sbom.{tbl} FORCE ROW LEVEL SECURITY;

            CREATE POLICY rls_{tbl}_select ON sbom.{tbl}
                FOR SELECT
                USING (
                    EXISTS (
                        SELECT 1
                        FROM sbom.sbom_uploads s
                        WHERE s.id = {tbl}.sbom_upload_id
                          AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                    )
                );
            CREATE POLICY rls_{tbl}_insert ON sbom.{tbl}
                FOR INSERT
                WITH CHECK (
                    EXISTS (
                        SELECT 1
                        FROM sbom.sbom_uploads s
                        WHERE s.id = {tbl}.sbom_upload_id
                          AND s.user_id = app_security.current_user_id()
                    )
                );
            CREATE POLICY rls_{tbl}_update ON sbom.{tbl}
                FOR UPDATE
                USING (
                    EXISTS (
                        SELECT 1
                        FROM sbom.sbom_uploads s
                        WHERE s.id = {tbl}.sbom_upload_id
                          AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                    )
                )
                WITH CHECK (
                    EXISTS (
                        SELECT 1
                        FROM sbom.sbom_uploads s
                        WHERE s.id = {tbl}.sbom_upload_id
                          AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                    )
                );
            CREATE POLICY rls_{tbl}_delete ON sbom.{tbl}
                FOR DELETE
                USING (
                    EXISTS (
                        SELECT 1
                        FROM sbom.sbom_uploads s
                        WHERE s.id = {tbl}.sbom_upload_id
                          AND (s.user_id = app_security.current_user_id() OR app_security.is_admin())
                    )
                );

            REVOKE ALL ON TABLE sbom.{tbl} FROM PUBLIC;
            GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE sbom.{tbl} TO zkp_sbom_role;
            """
        )


def downgrade() -> None:
    for tbl in ("spdx_relationships", "spdx_package_metadata", "spdx_document_metadata"):
        op.execute(
            f"""
            REVOKE ALL ON TABLE sbom.{tbl} FROM zkp_sbom_role;
            DROP POLICY IF EXISTS rls_{tbl}_delete ON sbom.{tbl};
            DROP POLICY IF EXISTS rls_{tbl}_update ON sbom.{tbl};
            DROP POLICY IF EXISTS rls_{tbl}_insert ON sbom.{tbl};
            DROP POLICY IF EXISTS rls_{tbl}_select ON sbom.{tbl};
            """
        )

    op.drop_index("ix_spdx_rel_upload_id", table_name="spdx_relationships", schema="sbom")
    op.drop_table("spdx_relationships", schema="sbom")

    op.drop_index("ix_spdx_pkg_meta_upload_id", table_name="spdx_package_metadata", schema="sbom")
    op.drop_table("spdx_package_metadata", schema="sbom")

    op.drop_index("ix_spdx_doc_meta_sha256", table_name="spdx_document_metadata", schema="sbom")
    op.drop_table("spdx_document_metadata", schema="sbom")

    op.drop_constraint("uq_sbom_components_id_upload", "components", type_="unique", schema="sbom")
