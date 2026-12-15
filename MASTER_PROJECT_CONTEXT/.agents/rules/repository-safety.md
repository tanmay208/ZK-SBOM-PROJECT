---
trigger: model_decision
description: Apply before repository inspection, edits, cleanup, test execution, or artifact handling.
---

# Repository Safety & Operational Preservation

**Authoritative References:** [DEVELOPMENT_WORKFLOW_AND_GUARDRAILS.md](../../DEVELOPMENT_WORKFLOW_AND_GUARDRAILS.md), [DATABASE_AND_MIGRATION_GUIDE.md](../../DATABASE_AND_MIGRATION_GUIDE.md), and [REPOSITORY_SAFETY.md](../../project_context/REPOSITORY_SAFETY.md)

1. **Git Working Tree Preservation**: Inspect `git status --short` before and after actions. Never run `git reset --hard`, `git clean -fd`, or blanket `git checkout -- .`.
2. **Protected Assets**: Preserve `MASTER_SEGMENT_32/`, `circuits_dev/`, `V2_CIRCUITS/` (including compiled `target/*.json` ACIR deliverables), `circuits_v2_vectors/`, `.bin/`, `archive/proofs/*.zip`, Alembic migrations `001`–`026`, `.env*`, and `MASTER_PROJECT_CONTEXT/` authoritative docs.
3. **Database & Container Policy**:
   - Canonical local DB is `zkp_sbom_local_dev` (`127.0.0.1:5433`, `ZKP_SBOM_LOCAL_DEV`, rev `026`). Do not run migrations, `DROP`/`TRUNCATE`, container rebuilds, or cluster-wide `test_phase3a_pg_rls_security.py` against live `5433`.
   - Supabase and remote environments are strictly **OFF-LIMITS** without explicit user authorization.
4. **Secret Protection**: Never print, copy, or expose `.env`, `.env.local_dev`, tokens, credentials, or private keys into reports, logs, or docs.
5. **Approval Boundaries**: Never execute unapproved cleanup batches, Stage 5C-2 proving (`bb prove`/`verify`/`write_vk`), Migration `027`, or Git commit/push without explicit user approval.
