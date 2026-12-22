# Current Project State & AI Account Handoff Ledger

**Last Verified:** 2026-12-21 (Master Prompt 64 Synchronization after MP55–MP63)
**Git Branch / HEAD:** `integration/role-consolidation-on-main` at `e886e427aa715dfde36fed37c2c07c9f6d50b1d4` (clean working tree; synchronized `0` behind / `0` ahead with `newrepo` — **DO NOT reset/discard/force-push or push to `origin`**)
**Canonical Local Database:** `zkp_sbom_local_dev` (`postgres:16-alpine`, `127.0.0.1:5433`, DB `ZKP_SBOM_LOCAL_DEV`) at Alembic revision **`026`** (live-verified PostgreSQL `16.15`, rev `026`, `2026-12-21`; no Migration `027` applied)
**Active Background Tasks:** **None** (MP52 safely paused after 6/6 compile, witness generation, and test suites; >5m `bb prove` run was cancelled)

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
| **Master Prompts 53–62 — Context, Cleanup & GitHub Sync** | `IMPLEMENTED_AND_VERIFIED` | 13 onboarding docs created; MP56–MP61 retired disposable caches, `scratch/`, `dist/`, Stage21/Stage-D legacy runners, `.bin/nargo`, and `backend/.pytest_cache/`; `bootstrap.ps1` & `scripts/inspect_staging_readonly.py` updated/restored; 4 logical commits pushed cleanly to `newrepo` (`e886e427aa715dfde36fed37c2c07c9f6d50b1d4`). |
| **Stage 5C-2..5C-5 (VK gen, Manifest, Mig `027`, Dispatch)** | `PLANNED` | **NOT STARTED** — awaiting Docker Desktop startup and explicit Stage 5C-2 authorization |
| **Phase 5 Workstreams 3–5 (VEX, CI/CD, SPDX)** | `PLANNED` | Not started |

---

## Repository Cleanup & Protected Paths Status (Post-MP61 / MP62)
- **Completed Cleanup (`MP56`–`MP61`):** Disposable build caches, `scratch/`, `dist/`, superseded docs/inventories, Stage21/Stage-D legacy acceptance runners (`run_live_256_acceptance*.py`, `recover_and_verify_acceptance_linux.py`, `audit_stage_d_final_evidence.py`, `.bak_d5_repair`, `launch_full_acceptance.sh`, `stage21_payload.json`), unused Linux ELF `.bin/nargo`, and `backend/.pytest_cache/` have been retired. `bootstrap.ps1` now points directly to `AI_AGENT_START_HERE.md` and `CURRENT_PROJECT_STATE.md`. `scripts/inspect_staging_readonly.py` is restored and active.
- **Preserved & Protected Paths:**
  - `archive/proofs/temp/` (`RAT-005`: `261` files, `751,992` B), remaining `master_archive/` (`138` files), and unlisted legacy scripts (e.g., `scripts/inspect_phase_a.py`) remain untouched.
  - `.bin/` retains active host verification launchers (`bb`, `bb.cmd`, `bb.exe`); container proving uses `/root/.nargo/bin/nargo` (`0.32.0`) and `bb` (`0.46.1`).
  - `V2_CIRCUITS/*/target/*.json` (all 6 SHA-256 verified), `MASTER_SEGMENT_32/`, `circuits_dev/`, `circuits_v2_vectors/`, `archive/proofs/*.zip`, `frontend/src/app/{certificates,proofs}/[id]/page.tsx`, and active frontend imports (`@/config/navigation`, `@/providers`, `@/api/types`) remain **protected**.

---

## Container & Service Inventory
All 10 local containers live-verified running on Docker Engine `29.10.2` (`12` CPUs, `15.62 GiB` RAM, `2026-12-21`): `zkp_sbom_local_dev` (`edd58c0ae3c1`, PostgreSQL `16.15`, rev `026`), `zkp_sbom_local_redis` (`a4c7df6ea7af`, `PONG`, `DBSIZE=0`), `mainproject-api-gateway-1` (`f28e904dac47`), `mainproject-sbom-service-1` (`193d9733b1a2`), `mainproject-policy-service-1` (`a897306c3ae4`), `mainproject-vulnerability-service-1` (`17ed4c0468a2`, `zkp_vuln_role`), `mainproject-vulnerability-worker-1` (`52eee2b7a6b3`, `zkp_vuln_scheduler_role`), `mainproject-zkp-service-1` (`24fb0662f2a2`, `nargo 0.32.0`, `bb 0.46.1`), `mainproject-zkp-worker-1` (`79324a5ce8a5`), `mainproject-verification-service-1` (`df953394c72a`).

## Next Authorized Action Gate
Wait for explicit user authorization before executing **Stage 5C-2** (`bb write_vk`, witness generation, sequential `bb prove` / `bb verify`, empirical proof-size measurements, and `V2_CIRCUITS/v2_manifest.json`) or Migration `027`.
