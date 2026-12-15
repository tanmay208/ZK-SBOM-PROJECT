# Database & Migration Guide

**Canonical Local Instance:** `zkp_sbom_local_dev` (`postgres:16-alpine`, `127.0.0.1:5433`, DB `ZKP_SBOM_LOCAL_DEV`)  
**Current Deployed Alembic Revision:** **`026`** (linear chain `001_initial` through `026`)  
**Supabase / Remote Databases:** **OFF-LIMITS / UNTOUCHED** without explicit owner authorization.

## Schema & Linear Migration History
- Logical schemas: `public`, `app_security`, `sbom`, `vulnerability`, `policy`, `zkp`, `verification`.
- **Revisions `001_initial..017`:** Baseline schemas, RBAC, certificates, shares, and D7 Snapshot TTL (`expires_at`, default `30d` / bounded `1h`–`365d` anchored to `frozen_at`, legacy `NULL` grandfathered).
- **Rev `018`:** `chunk_checkpoint_metadata` (`checkpoint_digest`, `verified_at` on `zkp.chunk_proof_sets`).
- **Rev `019` & `021`:** Phase 3A `ENABLE + FORCE RLS`, 6 runtime roles, `app_security.resolve_user_id` recursion fix.
- **Rev `020`:** Durable append-only `public.audit_events`.
- **Rev `022..024`:** Phase 4 `snapshot_vulnerabilities`, `vulnerability_enrichments`, `vulnerability_sources`, scheduling & sync counters.
- **Rev `025..026`:** Dedicated `zkp_vuln_scheduler_role`, `session_user` predicate `app_security.is_vuln_scheduler()`, and trigger `guard_vuln_source_scheduler_update()`.
- **Known V2 Integration Prerequisite (`PLANNED` Migration `027`):** `zkp.chunk_proof_sets` currently has `CheckConstraint('chunk_index >= 0 AND chunk_index < 32', name='chk_chunk_index_bounds')` (`zkp_models.py:90`), which must be widened to `< 128` for `d12` (`4,096` components) alongside V2 `ProofJob` versioning columns when Stage 5C-3 is authorized.

## Critical Guardrails
- `backend/alembic/staging_guard.py` (`CANONICAL_REVISION_CONTRACT_MAP`) maps `"015".."026"` -> `"v2"`; always test migrations on an isolated clone inside `zkp_sbom_local_dev` first (`pg_restore` without `--no-owner` to preserve `zkp_security_owner`).
- Never run `test_phase3a_pg_rls_security.py` or PG-5439 tests directly against the live `zkp_sbom_local_dev` cluster — their fixtures run cluster-wide `ALTER ROLE ... PASSWORD 'phase3a_runtime_pw'`.
