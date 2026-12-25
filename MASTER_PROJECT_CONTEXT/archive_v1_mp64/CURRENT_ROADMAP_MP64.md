# Authoritative Project Roadmap — ZK-SBOM Verify

> **SINGLE AUTHORITATIVE ROADMAP:** This document (`MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md`) is the **only authoritative current project roadmap**. Historical October 2026 stages (`A → B → C → D → E → F → G` and Master Prompts 1–6) are closed engineering history and preserved solely as historical records. Competing roadmap documents must link here and not redefine project phases.

---

## Completed Historical Foundation (Closed October 2026)
- **Stages A–G & Master Prompts 1–9:** Initial V1 baseline, RBAC consolidation (`vendor`, `buyer`, `admin`), Next.js frontend, D7/D9 acceptance, gateway hardening, and repository doc consolidation (`107ba79`). Status: `IMPLEMENTED_AND_VERIFIED` *(historical baseline)*.

---

## Current Five-Phase Project Roadmap

### Phase 1 — V1 Proving Performance `[IMPLEMENTED_AND_VERIFIED]`
- Bounded `ThreadPoolExecutor` (`ZKP_CHUNK_WORKERS`) chunk proving in `prover_service.py`, eliminating single-threaded serialization bottlenecks while preserving memory safety.

### Phase 2 — Reliable Proving Infrastructure `[IMPLEMENTED_AND_VERIFIED]`
- **2A:** Durable Redis-backed proving queue (`zkp_service/app/core/queue.py`) & dedicated worker (`zkp_service/app/worker.py`).
- **2B:** Durable validated chunk checkpointing (`checkpoint.py`, Alembic rev `018`) & idempotent final archive assembly.

### Phase 3 — Tenant Security and Operational Controls `[IMPLEMENTED_AND_VERIFIED]`
- **3A:** PostgreSQL `ENABLE + FORCE RLS` across all schemas and 6 least-privilege runtime roles (Alembic rev `019`, `021`).
- **3B:** Redis Lua distributed rate limiting (`shared/rate_limit.py`) & immutable durable `public.audit_events` (Alembic rev `020`).

### Phase 4 — Vulnerability Intelligence `[IMPLEMENTED_AND_VERIFIED]`
- Multi-source external providers (`NVD`, `OSV`, `FIRST EPSS`, `CISA KEV`, `GitHub Advisory`, `GitLab Advisory` [`CONFIGURATION_MISSING` locally without token], `CSV Import`), field-level precedence, historical EPSS/KEV observations, snapshot diff/remediation (Alembic rev `022`–`024`).
- Scheduled worker synchronization with PG+Redis locking & dedicated `zkp_vuln_scheduler_role` isolated via PostgreSQL `session_user` (Alembic rev `025`–`026`, locally deployed).

### Phase 5 — Advanced Cryptography and Enterprise Readiness `[IN PROGRESS — TEMPORARILY PAUSED AFTER STAGE 5C-1]`
Preserves the exact five approved Phase 5 workstreams (No SP1 or RISC Zero):

1. **Workstream 1 — V2 Dynamic-Depth Circuits:**
   - **5A (Specs MP48/49/49A):** `IMPLEMENTED_AND_VERIFIED` (`V2-DC`: depth classes `d ∈ {5, 7, 10, 12}` + shared `mid`/`final`).
   - **5B (Python Helpers, Manifest & Noir Vectors MP50):** `IMPLEMENTED_AND_VERIFIED` (`circuits_v2_vectors` `5/5` Noir `0.32.0`, Python foundation suite & `v2_manifest.py`).
   - **5C-1 (Noir Circuit Family Implementation MP52):** `IMPLEMENTED_NOT_FULLY_VERIFIED — CONDITIONAL PASS` (`6/6` V2 packages compiled via `nargo 0.32.0`, `8/8/8/8/5/4` ABIs validated, `24/24` V2 circuit-package Noir tests [`17/17` `shared_v2` sequential, `4/4` `segment_mid_v2`, `3/3` `segment_final_v2`], `5/5` separate `circuits_v2_vectors` tests, `29/29` combined Python tests [`test_v2_crypto_foundation.py` + `test_prover_service.py`], `d5` witness solved, `git diff --check` passed; empirical `bb prove`/`bb verify` incomplete after >5m container timeout — expected `2,400`/`2,304`/`2,272`B proof sizes remain unverified expectations).
   - **5C-2..5C-5 (Empirical `bb prove`/`verify`, VK/Manifest, Migration `027` [`chk_chunk_index_bounds < 128`], Prover/Verifier Dispatch, Deployment):** `PLANNED` *(awaiting explicit user authorization; `V2_CIRCUITS/*/target/*.json` compiled deliverables preserved in place)*.
2. **Workstream 2 — Full Cryptographic Policy Binding:**
   - 7-field `POLICY_V2_DOMAIN` Poseidon chain + authenticated `sbom_leaf_v2` & aggregate `vuln_leaf_v2` constrained in `V2_CIRCUITS/` (`5C-1`), awaiting empirical proving closure and backend/verifier integration in `5C-2..5C-4`. `IMPLEMENTED_NOT_FULLY_VERIFIED`.
3. **Workstream 3 — VEX Integration:** `PLANNED` (CycloneDX VEX / OpenVEX `not_affected` / `fixed` linkage into `SnapshotVulnerability`).
4. **Workstream 4 — CI/CD Integration:** `PLANNED` (Automated `.github/workflows` gates & headless CLI verification).
5. **Workstream 5 — SPDX and Supply-Chain Provenance:** `PLANNED` (SPDX parser normalization & SLSA/in-toto provenance checks).
