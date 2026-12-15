# Database Schema

## Current persistence model

SQLAlchemy model packages define persistence for:

- Users and roles.
- SBOM applications/components and canonical/commitment values.
- Vulnerability snapshots and component mappings.
- Security policies.
- Proof jobs, chunk proof sets, segment proofs, archive metadata, and status.
- Verification requests and idempotency identity.
- Verification certificates, signatures, and revocation metadata.

Models declare logical PostgreSQL schemas including sbom, vulnerability, policy, zkp, and verification; shared identity/authentication models are under backend/shared/models. Foreign keys, uniqueness, indexes, nullability, and delete behavior are defined by ORM metadata and Alembic migrations under backend/alembic/versions.

## Migration status & authoritative reference

The linear migration chain under `backend/alembic/versions/` currently runs from `001_initial_schema.py` through **`026_scheduler_database_role_isolation.py`** (`ZKP_SBOM_LOCAL_DEV` PostgreSQL `16.15` on `127.0.0.1:5433` deployed at revision `026`, with `ENABLE + FORCE RLS` across 7 least-privilege runtime roles). See [DATABASE_AND_MIGRATION_GUIDE.md](../../MASTER_PROJECT_CONTEXT/DATABASE_AND_MIGRATION_GUIDE.md) for current revision details and isolated testing guardrails.

## Configuration consistency note

Some legacy source comments and the default URL in backend/alembic.ini still name SQL Server. The checked-in backend/alembic/env.py loads environment configuration and replaces that URL with the PostgreSQL URL built by backend/shared/config.py before Alembic connects. This documentation pass did not change database configuration; reviewers should treat the PostgreSQL source/runtime report as current and review the stale fallback/comment text before using Alembic in a new environment.

## Local configuration

Database connection fields are read from environment configuration in backend/shared/config.py. Compose does not include a PostgreSQL container. Do not commit local database credentials.
