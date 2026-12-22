"""Phase 5C-3: expand zkp.chunk_proof_sets.chunk_index bound to < 128 for V2 dynamic depth.

Revision ID: 027
Revises: 026
Create Date: 2026-12-21

Supports V2 dynamic-depth chunk indices (up to depth class d=12, 4,096 leaves /
32 components per chunk = 128 chunks: indices 0..127) while preserving all
existing V1 records (indices 0..31), uq_chunk_index_per_job,
ix_zkp_chunk_proof_sets_job_status_idx, ENABLE + FORCE RLS, policies, and
least-privilege runtime-role grants unchanged.

Downgrade safety:
  Downgrading from 027 to 026 fails closed with an exception if any row in
  zkp.chunk_proof_sets has chunk_index >= 32, preventing data loss or an
  invalid constraint restoration.
"""

from typing import Sequence, Union

from alembic import op


revision: str = "027"
down_revision: Union[str, None] = "026"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_constraint(
        "chk_chunk_index_bounds",
        "chunk_proof_sets",
        schema="zkp",
        type_="check",
    )
    op.create_check_constraint(
        "chk_chunk_index_bounds",
        "chunk_proof_sets",
        "chunk_index >= 0 AND chunk_index < 128",
        schema="zkp",
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$
        DECLARE
            v_count bigint;
        BEGIN
            SELECT COUNT(*) INTO v_count
            FROM zkp.chunk_proof_sets
            WHERE chunk_index >= 32;

            IF v_count > 0 THEN
                RAISE EXCEPTION
                    'Cannot downgrade revision 027 to 026: % row(s) in zkp.chunk_proof_sets have chunk_index >= 32',
                    v_count;
            END IF;
        END
        $$;
        """
    )
    op.drop_constraint(
        "chk_chunk_index_bounds",
        "chunk_proof_sets",
        schema="zkp",
        type_="check",
    )
    op.create_check_constraint(
        "chk_chunk_index_bounds",
        "chunk_proof_sets",
        "chunk_index >= 0 AND chunk_index < 32",
        schema="zkp",
    )
