# Testing & Validation Guide

## 1. Python Unit, Regression & Phase 4 Tests
Run from `E:\Main Project` using `.venv\Scripts\python.exe`:
```powershell
$env:PYTHONPATH = 'E:\Main Project\backend'
& 'E:\Main Project\.venv\Scripts\python.exe' -m pytest `
  backend/shared/tests/test_v2_crypto_foundation.py `
  backend/vulnerability_service/tests/test_scheduler_system_identity.py `
  backend/vulnerability_service/tests/test_phase4_scheduled_sync_and_precedence.py `
  backend/vulnerability_service/tests/test_phase4_sources_and_csv.py `
  backend/vulnerability_service/tests/test_phase4_vulnerability_intelligence.py `
  backend/alembic/tests/test_migration_chain.py `
  backend/alembic/tests/test_staging_guard.py `
  backend/shared/tests/test_stage_g3_hardening.py `
  backend/zkp_service/tests/test_prover_service.py -q
```
- **Stage 5C-1 Combined Baseline (`MP52`):** `test_v2_crypto_foundation.py` + `test_prover_service.py` passed **`29/29`** in the reported combined execution (`24` + `5`).
- *Warning:* Do **NOT** run `test_phase3a_pg_rls_security.py` or PG-5439 tests directly against `zkp_sbom_local_dev` (`ALTER ROLE ... PASSWORD` mutates live cluster role passwords). Use isolated cloned DBs with `.env.local_dev` credentials without altering live cluster passwords.

## 2. Noir `0.32.0` Cross-Language & Circuit Soundness Tests
Pinned toolchain runs inside `mainproject-zkp-service-1` (`nargo 0.32.0`, `bb 0.46.1`):
- **V2 Circuit-Package Noir Tests (`24/24` passed in MP52):**
  - `shared_v2` (`17/17`): **MUST be executed sequentially** one test name at a time (`for t in ...; do nargo test "$t"; done`). Parallel `nargo test` execution on `shared_v2` previously encountered container **OOM exit code `137`**; sequential execution passed reliably.
  - `segment_mid_v2`: `4/4` passed (`nargo test`).
  - `segment_final_v2`: `3/3` passed (`nargo test`).
- **Cross-Language Vector Tests (`5/5` passed — separate from the 24 circuit-package tests):**
  - `circuits_v2_vectors`: copy to `/tmp/` inside the container and run `nargo test --show-output` (`5/5` passed).

## 3. Witness Generation vs. Proof Generation / Verification Distinction
- **`nargo execute witness`** evaluates circuit constraints for one input assignment and solves the witness (`segment_init_v2_d5` succeeded in MP52). It does **NOT** invoke Barretenberg (`bb`).
- **`bb prove` / `bb verify` (`0.46.1`)** performs cryptographic proof generation and verification against compiled ACIR JSONs. In Stage 5C-1, the `d5` `bb prove` run exceeded the 5-minute 2-CPU container window and was safely cancelled; therefore, **empirical V2 proof generation, verification, and proof sizes (`2,400`/`2,304`/`2,272` B expectations) remain unverified until Stage 5C-2**.

## 4. Infrastructure & Evidence Rules
- Check containers: `docker ps --format "table {{.ID}}\t{{.Names}}\t{{.Status}}"`; PG revision: `docker exec zkp_sbom_local_dev psql -U postgres -d ZKP_SBOM_LOCAL_DEV -t -A -c "SELECT version_num FROM alembic_version;"`.
- Never claim mocks, skipped tests, HTTP 200s, witness solving alone, or expected proof sizes establish live cryptographic proof validity.
