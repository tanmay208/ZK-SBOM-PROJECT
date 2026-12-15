"""Phase 4: durable scheduled synchronization state and counters.

Revision ID: 024
Revises: 023
Create Date: 2026-12-15

Extends vulnerability.vulnerability_sources with:
  - Per-source scheduling (schedule_enabled, sync_interval_minutes, next_run_at)
  - Distributed lease locking (lock_owner, lock_expires_at)
  - Retry tracking (retry_count, max_retries)
  - Granular sync counters (retrieved, normalized, inserted, updated, skipped, rejected)
  - Index on (enabled, schedule_enabled, next_run_at)
Preserves existing RLS policies and zkp_vuln_role-only grants.
"""

from typing import Sequence, Union

from alembic import op


revision: str = "024"
down_revision: Union[str, None] = "023"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE vulnerability.vulnerability_sources
            ADD COLUMN IF NOT EXISTS schedule_enabled boolean NOT NULL DEFAULT false,
            ADD COLUMN IF NOT EXISTS sync_interval_minutes integer NOT NULL DEFAULT 360,
            ADD COLUMN IF NOT EXISTS next_run_at timestamptz NULL,
            ADD COLUMN IF NOT EXISTS lock_owner varchar(128) NULL,
            ADD COLUMN IF NOT EXISTS lock_expires_at timestamptz NULL,
            ADD COLUMN IF NOT EXISTS retry_count integer NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS max_retries integer NOT NULL DEFAULT 3,
            ADD COLUMN IF NOT EXISTS last_records_retrieved integer NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS last_records_normalized integer NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS last_records_inserted integer NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS last_records_updated integer NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS last_records_skipped integer NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS last_records_rejected integer NOT NULL DEFAULT 0;

        CREATE INDEX IF NOT EXISTS ix_vuln_sources_schedule
            ON vulnerability.vulnerability_sources (enabled, schedule_enabled, next_run_at);
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP INDEX IF EXISTS vulnerability.ix_vuln_sources_schedule;

        ALTER TABLE vulnerability.vulnerability_sources
            DROP COLUMN IF EXISTS last_records_rejected,
            DROP COLUMN IF EXISTS last_records_skipped,
            DROP COLUMN IF EXISTS last_records_updated,
            DROP COLUMN IF EXISTS last_records_inserted,
            DROP COLUMN IF EXISTS last_records_normalized,
            DROP COLUMN IF EXISTS last_records_retrieved,
            DROP COLUMN IF EXISTS max_retries,
            DROP COLUMN IF EXISTS retry_count,
            DROP COLUMN IF EXISTS lock_expires_at,
            DROP COLUMN IF EXISTS lock_owner,
            DROP COLUMN IF EXISTS next_run_at,
            DROP COLUMN IF EXISTS sync_interval_minutes,
            DROP COLUMN IF EXISTS schedule_enabled;
        """
    )
