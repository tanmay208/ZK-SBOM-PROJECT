# Agent Instructions & Operational Rules

- **Project:** ZK-SBOM Verify — Privacy-Preserving Software Supply Chain Security
- **Workspace Root:** `E:\Main Project`
- **Authoritative Onboarding Entry Point:** [MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md](MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md)
- **Single Authoritative Roadmap:** [MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md](MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md)
- **Active Project State:** [MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md](MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md)
- **Operating Mode:** **LOCAL-ONLY**. No remote operations, deployments, Supabase access, or external environment access without explicit user authorization.

---

## 1. Mandatory Onboarding Sequence
Before proposing or executing any implementation, audit, cleanup, or deployment, inspect:
1. [MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md](MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md)
2. [MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md](MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md)
3. [MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md](MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md)
4. [MASTER_PROJECT_CONTEXT/SECURITY_ARCHITECTURE.md](MASTER_PROJECT_CONTEXT/SECURITY_ARCHITECTURE.md)
5. [MASTER_PROJECT_CONTEXT/CRYPTOGRAPHIC_ARCHITECTURE.md](MASTER_PROJECT_CONTEXT/CRYPTOGRAPHIC_ARCHITECTURE.md)
6. [MASTER_PROJECT_CONTEXT/DEVELOPMENT_WORKFLOW_AND_GUARDRAILS.md](MASTER_PROJECT_CONTEXT/DEVELOPMENT_WORKFLOW_AND_GUARDRAILS.md)

To inspect repository state cleanly from PowerShell, run `.\bootstrap.ps1`.

---

## 2. Authoritative Five-Phase Roadmap
Track all work strictly against [MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md](MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md):
- **Phases 1–4:** `IMPLEMENTED_AND_VERIFIED` & deployed locally (`ZKP_SBOM_LOCAL_DEV` PG `16.15` on `127.0.0.1:5433`, Alembic rev `026`, Redis `7`, dedicated `zkp_vuln_scheduler_role` & `ENABLE + FORCE RLS`).
- **Phase 5 — Advanced Cryptography & Enterprise Readiness:** Temporarily paused after **Stage 5C-1** (`V2_CIRCUITS/`: `IMPLEMENTED_NOT_FULLY_VERIFIED — CONDITIONAL PASS`; `bb prove`/`bb verify` and Stage 5C-2 await explicit authorization). Do not introduce SP1 or RISC Zero.

---

## 3. Product, Security & Cryptographic Invariants
1. **3-Role RBAC (`vendor`, `buyer`, `admin`):** Legacy `auditor` and `trusted_importer` remain decommissioned. Bearer tokens are held strictly in memory (`frontend/src/api/authTransport.ts`).
2. **PostgreSQL Isolation & Scheduler Security:** Preserve `ENABLE + FORCE RLS`, all 7 least-privilege runtime roles (`zkp_vuln_scheduler_role` isolated via `session_user` + `guard_vuln_source_scheduler_update()`), Redis Lua rate limiting, and append-only `public.audit_events`.
3. **V1 Cryptographic Preservation:** `MASTER_SEGMENT_32/`, `circuits_dev/`, `circuits_v2_vectors/`, V1 VKs, V1 proof formats (`2,304`/`2,272`/`2,240` bytes), V1 proof `.zip` archives, and historical certificates are **FROZEN**. Preserve `V2_CIRCUITS/*/target/*.json` as active Stage 5C-1 deliverables.
4. **Secret Protection:** Never read, print, commit, or expose `.env`, `.env.local_dev`, JWT/certificate keys, or DB passwords.
5. **Git & Approval Safety:** Never run `git reset --hard`, `git clean -fd`, `DROP`, Supabase mutations, container rebuilds, Stage 5C-2 proving, or Migration `027` without explicit user approval.
6. **Empirical Integrity:** Report only directly observed file paths, hashes, command outputs, and pass/fail/skip counts. Never equate witness generation, mocks, skipped tests, or expected proof sizes with verified proofs.
