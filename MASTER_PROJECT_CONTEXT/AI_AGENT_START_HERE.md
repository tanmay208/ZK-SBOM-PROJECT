# AI Agent Start Here — Mandatory Onboarding Entry Point

> **MANDATORY INSTRUCTION:** Before proposing code changes, audits, refactoring, cleanup, deployment, database operations, or architectural modifications, read this onboarding document and follow its mandatory reading sequence.

- **Project:** ZK-SBOM Verify — Privacy-Preserving Software Supply Chain Security
- **Repository Root:** `E:\Main Project` (`integration/role-consolidation-on-main`)
- **Authoritative Context Root:** `E:\Main Project\MASTER_PROJECT_CONTEXT\`
- **Authoritative Roadmap:** [CURRENT_ROADMAP.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md)
- **Active State & Handoff:** [CURRENT_PROJECT_STATE.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md)
- **Operating Mode:** **LOCAL-ONLY** (Canonical local PostgreSQL 16.15 `ZKP_SBOM_LOCAL_DEV` on `127.0.0.1:5433`, Alembic revision `026`). Supabase and remote environments are strictly off-limits without explicit user authorization.

---

## 1. What ZK-SBOM Is & What Problem It Solves
ZK-SBOM enables software **vendors** to prove that a private Software Bill of Materials (CycloneDX SBOM) complies with an **admin**-approved security policy against an **admin**-approved, frozen vulnerability intelligence snapshot, without revealing private SBOM component names, versions, or PURLs to **buyers** or third parties. Buyers independently verify zero-knowledge proofs against public cryptographic commitments ($R_{\text{SBOM}}$, $R_{\text{VulnDB}}$, $H_{\text{Policy}}$) and inspect issued certificates.

*Compliance Boundary:* A valid proof establishes compliance against a specific approved vulnerability snapshot and policy — never claim it proves an application is free of all possible vulnerabilities.

---

## 2. Mandatory Document-Reading Sequence
Every new AI agent or engineer MUST read these documents in order (no session history required):

1. [AI_AGENT_START_HERE.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md) *(this document)*
2. [PROJECT_OVERVIEW.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/PROJECT_OVERVIEW.md)
3. [CURRENT_PROJECT_STATE.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md)
4. [CURRENT_ROADMAP.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md)
5. [SYSTEM_ARCHITECTURE.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/SYSTEM_ARCHITECTURE.md)
6. [TECH_STACK_AND_ENVIRONMENT.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/TECH_STACK_AND_ENVIRONMENT.md)
7. [SECURITY_ARCHITECTURE.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/SECURITY_ARCHITECTURE.md)
8. [DATABASE_AND_MIGRATION_GUIDE.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/DATABASE_AND_MIGRATION_GUIDE.md)
9. [CRYPTOGRAPHIC_ARCHITECTURE.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/CRYPTOGRAPHIC_ARCHITECTURE.md)
10. [PHASE_5_V2_IMPLEMENTATION_STATUS.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/PHASE_5_V2_IMPLEMENTATION_STATUS.md)
11. [TESTING_AND_VALIDATION_GUIDE.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/TESTING_AND_VALIDATION_GUIDE.md)
12. [DEVELOPMENT_WORKFLOW_AND_GUARDRAILS.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/DEVELOPMENT_WORKFLOW_AND_GUARDRAILS.md)
13. [AI_AGENT_HANDOFF_CHECKLIST.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/AI_AGENT_HANDOFF_CHECKLIST.md)

---

## 3. Current Project State & Temporary Development Freeze
- **Phases 1–4:** `IMPLEMENTED_AND_VERIFIED` & deployed locally (`ZKP_SBOM_LOCAL_DEV` at Alembic `026`, 10 Docker containers healthy, dedicated `zkp_vuln_scheduler_role`; no Migration `027` applied).
- **Master Prompt 53–62 (Context Modernization, Cleanup & GitHub Sync):** Complete (`scratch/`, `dist/`, `master_archive/` duplicates, Stage21/Stage-D legacy runners, `.bin/nargo`, and `backend/.pytest_cache/` retired; `bootstrap.ps1` updated to `AI_AGENT_START_HERE.md` / `CURRENT_PROJECT_STATE.md`; `scripts/inspect_staging_readonly.py` restored and active; 4 logical commits pushed cleanly to `newrepo` at `e886e427aa715dfde36fed37c2c07c9f6d50b1d4`; `RAT-005` `archive/proofs/temp/` preserved untouched).
- **Phase 5 Status:** **TEMPORARILY PAUSED AFTER STAGE 5C-1** (`IMPLEMENTED_NOT_FULLY_VERIFIED — CONDITIONAL PASS`, zero active background tasks):
  - **5A (MP48/49/49A Specs):** `IMPLEMENTED_AND_VERIFIED` (`PASS`).
  - **5B (MP50 Python V2 helpers, manifest, vectors + Noir 0.32.0):** `IMPLEMENTED_AND_VERIFIED` (`PASS` — `5/5` `circuits_v2_vectors` tests + Python foundation tests).
  - **5C-1 (MP52 `V2_CIRCUITS/`):** `IMPLEMENTED_NOT_FULLY_VERIFIED — CONDITIONAL PASS` (`6/6` V2 circuits compiled via `nargo 0.32.0`, `8/8/8/8/5/4` ABIs validated, `24/24` V2 circuit-package Noir tests [`17/17` `shared_v2` sequential — parallel hits OOM `137`], `5/5` separate `circuits_v2_vectors` tests, `29/29` combined Python tests [`test_v2_crypto_foundation.py` + `test_prover_service.py`], `d5` witness solved, `git diff --check` passed; empirical `bb prove`/`bb verify` incomplete after >5m container timeout — expected `2,400`/`2,304`/`2,272`B sizes remain unverified expectations).
  - **Next Milestone — Stage 5C-2 & Migration `027`:** `PLANNED` — **DO NOT START without explicit user authorization.**

---

## 4. Major Invariants, V1/V2 Boundaries & Conflict Resolution
- **V1 & V2 Cryptographic Preservation:** `MASTER_SEGMENT_32/`, `circuits_dev/`, `circuits_v2_vectors/`, V1 verification keys, V1 proof formats (`2,304`/`2,272`/`2,240` bytes), V1 archives, and historical certificates are **FROZEN**. Active V2 Stage 5C-1 compiled ACIR deliverables (`V2_CIRCUITS/*/target/*.json`) are required for Stage 5C-2 and must **never** be deleted as build caches, moved during cleanup, or regenerated unnecessarily without hash verification. Never break V1 or silently route V1/V2.
- **No Unapproved Proving Systems:** Do NOT introduce SP1, RISC Zero, or alternative proving systems in Phase 5.
- **Protected Infrastructure & Paths:** `.bin/` (active host `bb`/`bb.cmd`/`bb.exe` launchers; `.bin/nargo` retired in MP61 — container proving uses `/root/.nargo/bin/nargo`), `archive/proofs/*.zip`, `archive/proofs/temp/` (`RAT-005`), `master_archive/`, `frontend/src/app/{certificates,proofs}/[id]/page.tsx`, and active frontend `@/*` imports remain strictly protected.
- **Security Controls:** Preserve 3-role RBAC (`admin`, `vendor`, `buyer`), PostgreSQL `ENABLE + FORCE RLS`, all 7 least-privilege runtime DB roles (`zkp_vuln_scheduler_role` isolated via `session_user`), Redis rate limiting, and immutable `public.audit_events`.
- **Conflict Resolution Policy:** Inspect actual source files, Docker/DB state, and test output first — the live local repository is the primary source of truth. For roadmap and current state, [CURRENT_ROADMAP.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md) and [CURRENT_PROJECT_STATE.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md) supersede any pre-Phase-1 October 2026 notes in [project_context/](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/project_context).
- **Actions Requiring Explicit User Approval:** Starting Stage 5C-2/Migration `027`, running `bb prove`/`verify`/`write_vk`, starting/rebuilding Docker containers, altering `.env*`, modifying Supabase/remote DBs, executing further repository cleanup (`RAT-005`, remaining `master_archive/`, unlisted Stage-A/D scripts), or `git commit`/`push`/`reset`.
