# Current Project State & AI Account Handoff Ledger

**Last Verified:** 2026-12-15 (Master Prompt 54 Synchronization after Master Prompts 52 and 53)
**Git Branch / HEAD:** `integration/role-consolidation-on-main` at `107ba79` (`M` dirty working tree containing accepted Phases 1–4 + MP50 + MP52 uncommitted work — **DO NOT reset/discard/commit without approval**)
**Canonical Local Database:** `zkp_sbom_local_dev` (`postgres:16-alpine`, `127.0.0.1:5433`, DB `ZKP_SBOM_LOCAL_DEV`) at Alembic revision **`026`** (no Migration `027` applied)
**Active Background Tasks:** **None** (`manage_task list` = 0 running tasks; MP52 safely paused after 6/6 compile, witness generation, and test suites; >5m `bb prove` run was cancelled)

---

## Status Matrix (Strict MP53/MP54 Labels)

| Area / Milestone | Status | Verified Evidence |
|---|---|---|
| **Original Stages A–G** | `IMPLEMENTED_AND_VERIFIED` | Historical foundation closed Oct 2026 |
| **Phase 1 — V1 Proving Performance** | `IMPLEMENTED_AND_VERIFIED` | Bounded `ThreadPoolExecutor` in `prover_service.py` |
| **Phase 2A/2B — Redis Worker & Checkpoints** | `IMPLEMENTED_AND_VERIFIED` | `zkp_service.app.worker`, `zkp_sbom_local_redis`, rev `018`, `checkpoint.py` |
| **Phase 3A/3B — RLS, Roles, Rate Limit & Audit** | `IMPLEMENTED_AND_VERIFIED` | `ENABLE + FORCE RLS`, rev `019`–`021`, Redis Lua limiter, immutable `public.audit_events` *(Note: legacy `test_phase3a_pg_rls_security.py` mutates cluster-wide role passwords on port `5439`; do NOT run against live canonical cluster)* |
| **Phase 4 — Vulnerability Intelligence & Isolated Scheduler** | `IMPLEMENTED_AND_VERIFIED` | `nvd`/`osv`/`epss`/`cisa_kev`/`github` live-validated (`gitlab` `CONFIGURATION_MISSING` locally); dedicated `zkp_vuln_scheduler_role` & `session_user` isolation deployed via rev `022`–`026` |
| **Phase 5A (MP48/49/49A) — V2 Specifications** | `IMPLEMENTED_AND_VERIFIED` | Specifications & genuine BN254 vectors completed (`PASS`) under `E:\Project_Audit_Reports\Master_Prompt_{48,49,49A}` |
| **Phase 5B (MP50) — V2 Python Helpers, Manifest & Noir Vectors** | `IMPLEMENTED_AND_VERIFIED` | `v2_commitments.py`, `v2_manifest.py`, `v2_vectors.py`, `circuits_v2_vectors/` (`5/5` Noir `0.32.0` tests) & Python foundation tests |
| **Phase 5C-1 (MP52) — V2 Noir Circuits (`V2_CIRCUITS/`)** | `IMPLEMENTED_NOT_FULLY_VERIFIED — CONDITIONAL PASS` | 6 binary circuits created (`segment_init_v2_d{5,7,10,12}`, `segment_mid_v2`, `segment_final_v2`) + `shared_v2`; **6/6 compiled** (`nargo 0.32.0`), ABIs verified (`8/8/8/8/5/4`), **24/24** V2 circuit-package Noir tests (`17/17` `shared_v2` sequential, `4/4` `segment_mid_v2`, `3/3` `segment_final_v2`), **5/5** separate `circuits_v2_vectors` tests, **29/29** combined Python tests (`test_v2_crypto_foundation.py` + `test_prover_service.py`), `d5` witness solved, `git diff --check` passed. **Outstanding:** Empirical `bb prove` & `bb verify` NOT completed (`d5` timed out >5m in 2-CPU container); expected proof sizes (`2,400`/`2,304`/`2,272` B) remain unverified expectations. |
| **Master Prompt 53 — Context Modernization & Cleanup Audit** | `IMPLEMENTED_AND_VERIFIED` | 13 cold-start onboarding docs created in `MASTER_PROJECT_CONTEXT/`, audit reports in `E:\Project_Audit_Reports\Master_Prompt_53\`, `PROPOSED_REPOSITORY_CLEANUP_MANIFEST.md` & `cleanup_manifest.json` **proposed only** |
| **Stage 5C-2..5C-5 (VK gen, Manifest, Mig `027`, Dispatch)** | `PLANNED` | **DEVELOPMENT TEMPORARILY PAUSED** awaiting Stage 5C-1 proof-verification closure / Stage 5C-2 authorization |
| **Phase 5 Workstreams 3–5 (VEX, CI/CD, SPDX)** | `PLANNED` | Not started |

---

## Master Prompt 53 Repository Cleanup Freeze Status
- **Cleanup Execution Status:** **UNAPPROVED AND UNEXECUTED.** Zero cleanup items (`CLN-01`..`CLN-16`) have been approved or applied.
- **Preserved Candidates & Protected Paths:**
  - `scratch/`, `.cache/`, `dist/`, `archive/proofs/temp/`, and other proposed candidates remain completely untouched.
  - `.bin/` (`bb`, `bb.cmd`, `bb.exe`, `nargo`) is a **protected local Noir/Barretenberg toolchain directory**.
  - `V2_CIRCUITS/*/target/*.json`, `MASTER_SEGMENT_32/`, `circuits_dev/`, `circuits_v2_vectors/`, `archive/proofs/*.zip`, `master_archive/`, the two tracked Next.js dynamic `[id]` routes (`frontend/src/app/{certificates,proofs}/[id]/page.tsx`), and active frontend imports (`@/config/navigation`, `@/providers`, `@/api/types`) remain **protected**.
  - `bootstrap.ps1` lines 12–13 contain a documented broken legacy `.context/` path reference; repair remains pending user approval under `CLN-04`.

---

## Live Container & Service Inventory
All 10 local Docker containers running & healthy: `zkp_sbom_local_dev` (`edd58c0ae3c1`, `026`), `zkp_sbom_local_redis` (`a4c7df6ea7af`), `mainproject-api-gateway-1` (`f28e904dac47`), `mainproject-sbom-service-1` (`193d9733b1a2`), `mainproject-policy-service-1` (`a897306c3ae4`), `mainproject-vulnerability-service-1` (`17ed4c0468a2`, `zkp_vuln_role`), `mainproject-vulnerability-worker-1` (`52eee2b7a6b3`, `zkp_vuln_scheduler_role`), `mainproject-zkp-service-1` (`24fb0662f2a2`), `mainproject-zkp-worker-1` (`79324a5ce8a5`), `mainproject-verification-service-1` (`df953394c72a`).

## Next Authorized Action Gate
1. Wait for explicit user decision on [PROPOSED_REPOSITORY_CLEANUP_MANIFEST.md](file:///E:/Project_Audit_Reports/Master_Prompt_53/PROPOSED_REPOSITORY_CLEANUP_MANIFEST.md) items (`CLN-01`..`CLN-16`), **and/or**
2. Wait for separate explicit user authorization before executing **Stage 5C-2** (empirical `bb prove`/`bb verify`, `bb write_vk`, `V2_CIRCUITS/v2_manifest.json`) or Migration `027`.
