# Testing and Validation Guide

## CI-Safe Automated Gates (Run Locally & in `.github/workflows/ci.yml`)
```powershell
# AST static security check (blocking)
python scripts/ci_static_security_check.py

# Headless Alembic head + V1/V2 manifest & dispatch hash check
python scripts/ci_verify_headless.py --expected-alembic-head 030 --check-hashes

# Python dependency consistency & vulnerability audits
python -m pip check
pip-audit -r requirements.txt
pip-audit -r requirements-dev.txt

# Docker Compose validation (no container restarts)
docker compose --env-file .env.local_dev -f docker/docker-compose.local.yml config -q
docker compose -f docker/docker-compose.yml config -q
```

## Frontend Checks (from `frontend/`)
```powershell
npm run typecheck    # tsc --noEmit
npm run lint         # eslint
npm test             # tsx --test src/**/*.test.ts (133 unit/contract tests)
npm run build        # production Next.js build
```

## Backend Tests (from repository root or `backend/`)
Key regression suites covering security, SPDX, VEX, V1/V2 dispatch, parallel chunk orchestration, Compose contracts, and migrations:
```powershell
python -m pytest \
  backend/shared/tests/test_ci_verify_headless.py \
  backend/shared/tests/test_mfap01_env03_remediation.py \
  backend/shared/tests/test_mfap10_observability.py \
  backend/shared/tests/test_version_dispatch.py \
  backend/shared/tests/test_v2_crypto_foundation.py \
  backend/sbom_service/tests/test_spdx_and_provenance.py \
  backend/vulnerability_service/tests/test_vex_integration.py \
  backend/zkp_service/tests/test_v2_parallel_chunk_orchestration.py \
  backend/zkp_service/tests/test_migration_030_and_authentic_smt.py \
  -q
```
*Note: Live-infrastructure tests (`test_mp70_versioned_integration.py::test_live_redis_...`, `test_mp71_v2_runtime_prover.py::test_mp71_v2_worker_...`, `test_mp82_v2_runtime_integration.py`) require live Docker PG/Redis/Noir/Barretenberg and are excluded from hosted CI.*

## Secret Scanning
Always run Gitleaks on external audit report folders before concluding:
```powershell
gitleaks detect --source <report-dir> --no-git --no-banner --redact
```
