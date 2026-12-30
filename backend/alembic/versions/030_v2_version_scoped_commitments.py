"""MFAP 6B: add version-scoped V2 proof-job metadata and zkp.v2_job_commitments.

Revision ID: 030
Revises: 029
Create Date: 2026-12-30

Strictly additive migration within the ``zkp`` schema that introduces unambiguous
version-scoped V2 commitment persistence without altering any V1 row, column
semantics, frozen cryptographic artifacts, or historical migrations 001-029:

  1. Adds nullable V2 metadata columns to ``zkp.proof_jobs``:
       - protocol_version
       - public_input_schema_version
       - depth_class
       - manifest_digest
       - total_chunks
       - total_segments
     with strict CHECK constraints ensuring new V2 rows carry complete,
     internally consistent metadata while existing V1 rows stay intact (NULL).

  2. Creates ``zkp.v2_job_commitments`` (1:1 with ``zkp.proof_jobs``):
     Stores the exact V2 SBOM root, V2 256-level vulnerability SMT root,
     authoritative 7-field V2 policy commitment + immutable policy parameters,
     depth class, topology counts, active component count, protocol/schema
     version, and manifest digest with FKs to ``zkp.proof_jobs``,
     ``sbom.sbom_uploads``, ``vulnerability.vulnerability_snapshots``, and
     ``policy.security_policies``.

Security model mirrors Migration 019 (zkp.proof_jobs):
  - ENABLE + FORCE ROW LEVEL SECURITY on zkp.v2_job_commitments.
  - SELECT: job owner OR admin OR zkp_security_owner OR active proof share reader.
  - INSERT: owner only, with cross-FK consistency against parent zkp.proof_jobs.
  - UPDATE / DELETE: owner OR admin.
  - Least-privilege grants:
      * zkp_zkp_api_role: SELECT
      * zkp_zkp_worker_role: SELECT, INSERT, UPDATE
      * zkp_verification_role: SELECT
    Zero grants to PUBLIC, anon, authenticated, service_role, or other zkp_* roles.

Note: Does NOT alter app_security.is_vuln_scheduler() (CLOSURE-DEF-01 remains
owner-gated) and does NOT alter vulnerability.snapshot_vulnerabilities grants.

Downgrade safety:
  Refuses to downgrade (RAISE EXCEPTION) if any row exists in
  ``zkp.v2_job_commitments`` or any ``zkp.proof_jobs`` row has
  ``protocol_version = '2.0'``.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision: str = "030"
down_revision: Union[str, None] = "029"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Additive nullable version-scoped metadata columns on zkp.proof_jobs
    op.add_column("proof_jobs", sa.Column("protocol_version", sa.String(10), nullable=True), schema="zkp")
    op.add_column("proof_jobs", sa.Column("public_input_schema_version", sa.String(16), nullable=True), schema="zkp")
    op.add_column("proof_jobs", sa.Column("depth_class", sa.Integer(), nullable=True), schema="zkp")
    op.add_column("proof_jobs", sa.Column("manifest_digest", sa.CHAR(64), nullable=True), schema="zkp")
    op.add_column("proof_jobs", sa.Column("total_chunks", sa.Integer(), nullable=True), schema="zkp")
    op.add_column("proof_jobs", sa.Column("total_segments", sa.Integer(), nullable=True), schema="zkp")

    op.create_check_constraint(
        "chk_proof_jobs_protocol_version",
        "proof_jobs",
        "protocol_version IS NULL OR protocol_version IN ('1.0', '2.0')",
        schema="zkp",
    )
    op.create_check_constraint(
        "chk_proof_jobs_v2_metadata_complete",
        "proof_jobs",
        """
        (protocol_version IS NULL)
        OR (
            protocol_version = '1.0'
            AND (public_input_schema_version IS NULL OR public_input_schema_version = 'v1')
        )
        OR (
            protocol_version = '2.0'
            AND public_input_schema_version IS NOT NULL
            AND public_input_schema_version = 'v2'
            AND depth_class IS NOT NULL
            AND depth_class IN (5, 7, 10, 12)
            AND manifest_digest IS NOT NULL
            AND manifest_digest ~ '^[0-9a-f]{64}$'
            AND total_chunks IS NOT NULL
            AND total_chunks = CASE depth_class
                WHEN 5 THEN 1
                WHEN 7 THEN 4
                WHEN 10 THEN 32
                WHEN 12 THEN 128
            END
            AND total_segments IS NOT NULL
            AND total_segments = total_chunks * 8
        )
        """,
        schema="zkp",
    )
    op.create_index(
        "ix_zkp_proof_jobs_protocol_version",
        "proof_jobs",
        ["protocol_version", "depth_class"],
        schema="zkp",
    )

    # 2. Dedicated version-scoped V2 commitment table (1:1 with zkp.proof_jobs)
    op.create_table(
        "v2_job_commitments",
        sa.Column(
            "proof_job_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("zkp.proof_jobs.id", ondelete="CASCADE"),
            primary_key=True,
            nullable=False,
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("public.users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "sbom_upload_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("sbom.sbom_uploads.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "snapshot_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("vulnerability.vulnerability_snapshots.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "policy_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("policy.security_policies.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("protocol_version", sa.String(10), nullable=False, server_default=sa.text("'2.0'")),
        sa.Column("public_input_schema_version", sa.String(16), nullable=False, server_default=sa.text("'v2'")),
        sa.Column("manifest_digest", sa.CHAR(64), nullable=False),
        sa.Column("depth_class", sa.Integer(), nullable=False),
        sa.Column("total_chunks", sa.Integer(), nullable=False),
        sa.Column("total_segments", sa.Integer(), nullable=False),
        sa.Column("active_component_count", sa.Integer(), nullable=False),
        sa.Column("sbom_root_v2", sa.String(66), nullable=False),
        sa.Column("vulnerability_smt_root_v2", sa.String(66), nullable=False),
        sa.Column("policy_commitment_v2", sa.String(66), nullable=False),
        sa.Column("policy_id_field", sa.String(66), nullable=False),
        sa.Column("policy_revision", sa.Integer(), nullable=False),
        sa.Column("policy_max_cvss_int", sa.Integer(), nullable=False),
        sa.Column("policy_min_coverage_pct", sa.Integer(), nullable=False),
        sa.Column("policy_allow_unscored", sa.Boolean(), nullable=False),
        sa.Column("policy_ecosystem_mask", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.CheckConstraint(
            "protocol_version = '2.0' AND public_input_schema_version = 'v2'",
            name="chk_v2_jc_protocol_schema",
        ),
        sa.CheckConstraint(
            "manifest_digest ~ '^[0-9a-f]{64}$'",
            name="chk_v2_jc_manifest_hex",
        ),
        sa.CheckConstraint(
            """
            depth_class IN (5, 7, 10, 12)
            AND total_chunks = CASE depth_class
                WHEN 5 THEN 1
                WHEN 7 THEN 4
                WHEN 10 THEN 32
                WHEN 12 THEN 128
            END
            AND total_segments = total_chunks * 8
            """,
            name="chk_v2_jc_depth_topology",
        ),
        sa.CheckConstraint(
            """
            active_component_count >= 1
            AND active_component_count <= CASE depth_class
                WHEN 5 THEN 32
                WHEN 7 THEN 128
                WHEN 10 THEN 1024
                WHEN 12 THEN 4096
            END
            """,
            name="chk_v2_jc_active_bounds",
        ),
        sa.CheckConstraint(
            """
            sbom_root_v2 ~ '^0x[0-9a-f]{64}$'
            AND vulnerability_smt_root_v2 ~ '^0x[0-9a-f]{64}$'
            AND policy_commitment_v2 ~ '^0x[0-9a-f]{64}$'
            AND policy_id_field ~ '^0x[0-9a-f]{64}$'
            """,
            name="chk_v2_jc_roots_hex",
        ),
        sa.CheckConstraint(
            """
            policy_revision >= 1
            AND policy_max_cvss_int BETWEEN 0 AND 100
            AND policy_min_coverage_pct BETWEEN 0 AND 100
            AND policy_ecosystem_mask BETWEEN 1 AND 31
            """,
            name="chk_v2_jc_policy_params",
        ),
        schema="zkp",
    )

    op.create_index("ix_v2_jc_user_id", "v2_job_commitments", ["user_id"], schema="zkp")
    op.create_index(
        "ix_v2_jc_sbom_snap_policy",
        "v2_job_commitments",
        ["sbom_upload_id", "snapshot_id", "policy_id"],
        schema="zkp",
    )
    op.create_index("ix_v2_jc_manifest_digest", "v2_job_commitments", ["manifest_digest"], schema="zkp")

    op.execute(
        """
        ALTER TABLE zkp.v2_job_commitments ENABLE ROW LEVEL SECURITY;
        ALTER TABLE zkp.v2_job_commitments FORCE ROW LEVEL SECURITY;

        CREATE POLICY rls_v2_jc_select ON zkp.v2_job_commitments
            FOR SELECT
            USING (
                user_id = app_security.current_user_id()
                OR app_security.is_admin()
                OR CURRENT_USER = 'zkp_security_owner'
                OR app_security.has_active_share_for_job(proof_job_id)
            );
        CREATE POLICY rls_v2_jc_insert ON zkp.v2_job_commitments
            FOR INSERT
            WITH CHECK (
                user_id = app_security.current_user_id()
                AND EXISTS (
                    SELECT 1
                    FROM zkp.proof_jobs pj
                    WHERE pj.id = v2_job_commitments.proof_job_id
                      AND pj.user_id = v2_job_commitments.user_id
                      AND pj.sbom_upload_id = v2_job_commitments.sbom_upload_id
                      AND pj.snapshot_id = v2_job_commitments.snapshot_id
                      AND pj.policy_id = v2_job_commitments.policy_id
                      AND pj.protocol_version = '2.0'
                )
            );
        CREATE POLICY rls_v2_jc_update ON zkp.v2_job_commitments
            FOR UPDATE
            USING (user_id = app_security.current_user_id() OR app_security.is_admin())
            WITH CHECK (user_id = app_security.current_user_id() OR app_security.is_admin());
        CREATE POLICY rls_v2_jc_delete ON zkp.v2_job_commitments
            FOR DELETE
            USING (user_id = app_security.current_user_id() OR app_security.is_admin());

        REVOKE ALL ON TABLE zkp.v2_job_commitments FROM PUBLIC;
        GRANT SELECT ON TABLE zkp.v2_job_commitments TO zkp_zkp_api_role, zkp_verification_role;
        GRANT SELECT, INSERT, UPDATE ON TABLE zkp.v2_job_commitments TO zkp_zkp_worker_role;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$
        DECLARE
            v_jc_count bigint;
            v_pj_count bigint;
        BEGIN
            SELECT COUNT(*) INTO v_jc_count FROM zkp.v2_job_commitments;
            IF v_jc_count > 0 THEN
                RAISE EXCEPTION
                    'Cannot downgrade revision 030 to 029: % row(s) exist in zkp.v2_job_commitments',
                    v_jc_count;
            END IF;

            SELECT COUNT(*) INTO v_pj_count
            FROM zkp.proof_jobs
            WHERE protocol_version = '2.0';
            IF v_pj_count > 0 THEN
                RAISE EXCEPTION
                    'Cannot downgrade revision 030 to 029: % V2 row(s) exist in zkp.proof_jobs',
                    v_pj_count;
            END IF;
        END
        $$;
        """
    )

    op.execute(
        """
        REVOKE ALL ON TABLE zkp.v2_job_commitments FROM zkp_zkp_api_role, zkp_zkp_worker_role, zkp_verification_role;
        DROP POLICY IF EXISTS rls_v2_jc_delete ON zkp.v2_job_commitments;
        DROP POLICY IF EXISTS rls_v2_jc_update ON zkp.v2_job_commitments;
        DROP POLICY IF EXISTS rls_v2_jc_insert ON zkp.v2_job_commitments;
        DROP POLICY IF EXISTS rls_v2_jc_select ON zkp.v2_job_commitments;
        """
    )

    op.drop_index("ix_v2_jc_manifest_digest", table_name="v2_job_commitments", schema="zkp")
    op.drop_index("ix_v2_jc_sbom_snap_policy", table_name="v2_job_commitments", schema="zkp")
    op.drop_index("ix_v2_jc_user_id", table_name="v2_job_commitments", schema="zkp")
    op.drop_table("v2_job_commitments", schema="zkp")

    op.drop_index("ix_zkp_proof_jobs_protocol_version", table_name="proof_jobs", schema="zkp")
    op.drop_constraint("chk_proof_jobs_v2_metadata_complete", "proof_jobs", type_="check", schema="zkp")
    op.drop_constraint("chk_proof_jobs_protocol_version", "proof_jobs", type_="check", schema="zkp")

    op.drop_column("proof_jobs", "total_segments", schema="zkp")
    op.drop_column("proof_jobs", "total_chunks", schema="zkp")
    op.drop_column("proof_jobs", "manifest_digest", schema="zkp")
    op.drop_column("proof_jobs", "depth_class", schema="zkp")
    op.drop_column("proof_jobs", "public_input_schema_version", schema="zkp")
    op.drop_column("proof_jobs", "protocol_version", schema="zkp")
