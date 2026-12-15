---
trigger: model_decision
description: Apply when changing or reviewing security boundaries, authentication, authorization, verification decisions, certificates, or sensitive data handling.
---

# Security Boundaries & Operational Isolation

**Authoritative Specifications:** [SECURITY_ARCHITECTURE.md](../../SECURITY_ARCHITECTURE.md), [SECURITY_RULES.md](../../project_context/SECURITY_RULES.md), and [ARCHITECTURE.md](../../project_context/ARCHITECTURE.md)

1. **Untrusted Client Inputs**: Treat all incoming client requests, forms, and proof artifacts as untrusted. Enforce authorization, tenant ownership, and Pydantic schema validation in backend services.
2. **Consolidated 3-Role RBAC & Two-Person Integrity**: Active roles are strictly `vendor`, `buyer`, and `admin` (legacy `auditor` and `trusted_importer` decommissioned). Ingestion (`pending`) and `approved`/`frozen`/`revoked` transitions enforce Two-Person Integrity (`creator != approver`).
3. **PostgreSQL RLS & Scheduler Isolation**: Preserve `ENABLE + FORCE RLS`, all 7 least-privilege `NOSUPERUSER`/`NOBYPASSRLS` roles, `zkp_vuln_scheduler_role` (`session_user` + `guard_vuln_source_scheduler_update()`), Redis Lua distributed rate limiting, and immutable `public.audit_events`.
4. **Fail-Closed Verification**: Only an explicit Boolean `true` from the official verifier on a `frozen` (and policy-compliant) snapshot may issue a certificate.
5. **Data Privacy & In-Memory Auth**: Private vendor data (raw CycloneDX JSON, PURLs, component versions) must never leak across buyer endpoints or logs; frontend bearer tokens remain strictly in memory (`authTransport.ts`).
6. **Secrets Protection**: Never expose `.env`, `.env.local_dev`, credentials, JWT secrets, private keys, or tokens in outputs, logs, or commits.
