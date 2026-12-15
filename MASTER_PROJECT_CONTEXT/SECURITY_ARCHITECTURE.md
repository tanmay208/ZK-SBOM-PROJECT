# Security Architecture & Invariants

*(Supersedes outdated Oct-2026 notes when they differ; detailed legacy rules in [project_context/SECURITY_RULES.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/project_context/SECURITY_RULES.md).)*

## 1. Consolidated 3-Role RBAC Model
- Active roles strictly: `vendor`, `buyer`, `admin`. Legacy `auditor` and `trusted_importer` remain decommissioned.
- Frontend holds bearer tokens strictly in memory (`authTransport.ts`).

## 2. Database Least-Privilege & PostgreSQL RLS (`ENABLE + FORCE RLS`)
All 7 runtime roles are `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`:
- `zkp_sbom_role`, `zkp_vuln_role`, `zkp_policy_role`, `zkp_zkp_api_role`, `zkp_zkp_worker_role`, `zkp_verification_role` (Phase 3A rev `019`, `021`).
- **`zkp_vuln_scheduler_role`** (Phase 4 rev `026`): `LOGIN NOINHERIT`, zero membership in `zkp_vuln_role` or `zkp_security_owner`. Activated solely by `session_user = 'zkp_vuln_scheduler_role' AND app_security.current_user_id() IS NULL`. `BEFORE UPDATE` trigger `guard_vuln_source_scheduler_update()` prevents scheduler updates to admin config (`enabled`, `schedule_enabled`, `sync_interval_minutes`, `base_url`, `auth_mode`, `credential_env_var`, `max_retries`) or setting `updated_by`.
- Tenant context is bound per-transaction via `set_session_tenant_user_id(db, user_id)` (`app.current_user_id`) and cleared when `set_session_system_principal(db, "vulnerability_scheduler")` is used by the background scheduler worker.

## 3. Operational Security Controls
- **Distributed Rate Limiting (`backend/shared/rate_limit.py`):** Redis Lua token-bucket / sliding-window rate limits.
- **Immutable Audit Trail (`public.audit_events`, `backend/shared/audit.py`):** Protected by `ENABLE + FORCE RLS` + `trg_audit_events_immutable` (`UPDATE`/`DELETE` blocked). Scheduled system syncs record `actor_user_id = NULL`, `actor_id = "system:vulnerability_scheduler"`, `actor_type = "system"`; human admin operations retain the human admin UUID.
- **Privacy & Secret Redaction:** Never log or expose `.env*` secrets, raw SBOM PURLs, private witnesses, or provider API keys (`SecurityAwareFilter`, `redact_secrets`).
