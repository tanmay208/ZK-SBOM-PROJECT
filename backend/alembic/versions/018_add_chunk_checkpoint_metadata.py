"""add chunk checkpoint metadata and resume lookup index

Revision ID: 018
Revises: 017
Create Date: 2026-12-14

Schema Updates:
zkp.chunk_proof_sets:
  - checkpoint_digest: VARCHAR(128) NULL (deterministic cryptographic identity binding
    proof_job_id, upstream IDs, public commitments, segment hash chain, and circuit/VK identity)
  - verified_at: TIMESTAMP WITH TIME ZONE NULL (UTC completion/self-verification timestamp)
  - ix_zkp_chunk_proof_sets_job_status_idx: INDEX (proof_job_id, status, chunk_index)

All additions are nullable / additive so existing historical completed proof records remain
100% intact and readable.
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = "018"
down_revision: Union[str, None] = "017"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "chunk_proof_sets",
        sa.Column("checkpoint_digest", sa.String(128), nullable=True),
        schema="zkp",
    )
    op.add_column(
        "chunk_proof_sets",
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        schema="zkp",
    )
    op.create_index(
        "ix_zkp_chunk_proof_sets_job_status_idx",
        "chunk_proof_sets",
        ["proof_job_id", "status", "chunk_index"],
        schema="zkp",
    )


def downgrade() -> None:
    op.drop_index(
        "ix_zkp_chunk_proof_sets_job_status_idx",
        table_name="chunk_proof_sets",
        schema="zkp",
    )
    op.drop_column("chunk_proof_sets", "verified_at", schema="zkp")
    op.drop_column("chunk_proof_sets", "checkpoint_digest", schema="zkp")
