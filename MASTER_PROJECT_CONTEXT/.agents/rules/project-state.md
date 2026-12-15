---
trigger: model_decision
description: Apply when planning work, proposing stages, interpreting project status, or updating project documentation.
---

# Project State & Roadmap Discipline

- **Authoritative Onboarding:** [AI_AGENT_START_HERE.md](../../AI_AGENT_START_HERE.md)
- **Single Authoritative Roadmap:** [CURRENT_ROADMAP.md](../../CURRENT_ROADMAP.md)
- **Active Project State:** [CURRENT_PROJECT_STATE.md](../../CURRENT_PROJECT_STATE.md)

1. **Single Authoritative Five-Phase Roadmap**: Follow strictly [CURRENT_ROADMAP.md](../../CURRENT_ROADMAP.md):
   - **Phases 1–4** (`V1 Proving Performance`, `Redis Worker & Checkpoints`, `RLS/Roles/Rate Limit/Audit`, `Multi-Source Vulnerability Intelligence & Isolated Scheduler`): `IMPLEMENTED_AND_VERIFIED` locally.
   - **Phase 5 (`Advanced Cryptography & Enterprise Readiness`):** Paused after **Stage 5C-1** (`IMPLEMENTED_NOT_FULLY_VERIFIED — CONDITIONAL PASS`; `bb prove`/`bb verify`, Stage 5C-2..5C-5, Migration `027`, and Workstreams 3–5 await explicit user authorization).
   Never create competing roadmaps, introduce SP1/RISC Zero, or mark unverified work complete.

2. **Mandatory Evidence & Status Labels**:
   - **`IMPLEMENTED_AND_VERIFIED`**: Direct empirical verification exists in current repo code, DB, or test outputs.
   - **`IMPLEMENTED_NOT_FULLY_VERIFIED`**: Implemented and partially checked (e.g., Stage 5C-1 compiled + unit-tested, empirical `bb prove`/`verify` pending).
   - **`PLANNED` / `DEFERRED` / `UNVERIFIED`**: Not yet built or empirically confirmed.
   Never promote status without citing concrete observed output, log, or SHA-256 evidence.

3. **Operating Mode & Database Isolation**:
   - Mode: Strictly **LOCAL-ONLY**. Remote operations and Supabase (`5432`) are off-limits without explicit user authorization.
   - Canonical local database: Docker PostgreSQL `16.15` (`zkp_sbom_local_dev`, `127.0.0.1:5433`, DB `ZKP_SBOM_LOCAL_DEV`) at Alembic revision **`026`**.

4. **Cryptographic & Verification Boundaries**:
   - Mocks (`AUD-A-003`), skipped tests (`F2-C-001`), HTTP `200`s, and witness solving (`nargo execute`) do not prove zero-knowledge cryptographic validity.

5. **Stateless Recovery**:
   - Reconstruct session context from [AI_AGENT_START_HERE.md](../../AI_AGENT_START_HERE.md), [CURRENT_PROJECT_STATE.md](../../CURRENT_PROJECT_STATE.md), and `.\bootstrap.ps1`.
