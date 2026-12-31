# Development and Setup Guide

Complete reproducible setup instructions for a new developer cloning ZK-SBOM Verify.

## 1. Prerequisites
- **OS:** Windows 11 with PowerShell 5.1+ (or Linux/macOS with minor shell adaptations).
- **Git:** Installed and able to access `newrepo` (`https://github.com/tanmay208/ZK-SBOM-PROJECT.git`).
- **Python:** `3.11+` (Docker images use `python:3.11-slim`; CI uses Python `3.12`).
- **Node.js & npm:** Node `22` (matches CI) and npm for `frontend/`.
- **Docker Desktop:** Required for local microservices, Redis, and PostgreSQL (`zkp_sbom_local_dev`).
- **Circuit Artifacts:** `MASTER_SEGMENT_32/` (ACIR JSONs & VKs are gitignored locally — obtain matching artifacts per `backend/shared/crypto/profile.json`), `V2_CIRCUITS/` (included in repo, `v2_manifest.json` pinned), and read-only CRS directories (`bn254_g1.dat`, `bn254_g2.dat`) for real proving/verification.

## 2. Clone & Python Setup
```powershell
git clone https://github.com/tanmay208/ZK-SBOM-PROJECT.git
cd ZK-SBOM-PROJECT

# Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install runtime + development/test dependencies
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```
*(Note: `requirements-dev.txt` includes `-r requirements.txt`, which includes `-r backend/shared/requirements.txt` plus `python-dotenv==1.2.3`. Service Dockerfiles install `backend/shared/requirements.txt` directly. `backend/vulnerability_service/requirements.txt` adds `httpx==0.28.1`.)*

## 3. Frontend Setup
```powershell
cd frontend
npm ci
# Create local env file (gitignored) pointing to the local Nginx gateway:
# NEXT_PUBLIC_API_URL=http://127.0.0.1:8000
```

## 4. Environment Configuration (Local Only — Never Commit Secrets)
- Copy `.env.local_dev.example` → `.env.local_dev` (gitignored).
- Populate strong unique values for: `JWT_SECRET_KEY` (>=32 chars), `CERTIFICATE_SECRET_KEY` (>=32 chars, distinct), `REDIS_PASSWORD`, and all 7 `DB_PASSWORD_*` role variables (`DB_PASSWORD_SBOM`, `DB_PASSWORD_VULN`, `DB_PASSWORD_VULN_SCHEDULER`, `DB_PASSWORD_POLICY`, `DB_PASSWORD_ZKP_API`, `DB_PASSWORD_ZKP_WORKER`, `DB_PASSWORD_VERIFICATION`).
- Do **NOT** copy or modify root `.env` unless explicitly configuring a separate target environment.

## 5. Local Database & Docker Stack
```powershell
# Ensure external Docker network exists
docker network inspect zkp_sbom_local_net >$null 2>&1; if ($LASTEXITCODE -ne 0) { docker network create zkp_sbom_local_net }

# Validate Compose files before starting (non-destructive)
docker compose --env-file .env.local_dev -f docker/docker-compose.local.yml config -q
docker compose -f docker/docker-compose.yml config -q

# Start local stack (requires running zkp_sbom_local_dev PG 16.15 at Alembic rev 030)
docker compose --env-file .env.local_dev -f docker/docker-compose.local.yml up -d
```

## 6. Bootstrap & Health Verification
```powershell
# Run read-only onboarding snapshot (safe from any directory; never overwrites .env* or DB)
.\scripts\bootstrap.ps1

# Verify gateway and service health
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health
```
Start the frontend dev server from `frontend/`: `npm run dev` → open `http://localhost:3000`.

## 7. Common Setup Failures
| Symptom | Cause & Fix |
|---|---|
| `REDIS_PASSWORD must be set` | Missing `--env-file .env.local_dev` when invoking `docker compose -f docker/docker-compose.local.yml` |
| `ConfigurationError: DB_HOST/DB_PORT` | `ENVIRONMENT=local_dev` requires `127.0.0.1:5433` (host) or `zkp_sbom_local_dev:5432` (container) |
| `CryptoProfileConfigError` | Missing local `MASTER_SEGMENT_32/*/target/{*.json,vk}` matching `backend/shared/crypto/profile.json` |
| `413 Request Entity Too Large` | SBOM JSON body exceeded `10 MiB` Nginx/FastAPI cap (UI raw file cap is `8 MiB`; JSON escaping expands pretty-printed payloads) |
| `503 Rate limiting service unavailable` | Redis down or `REDIS_URL` misconfigured (sensitive limiters fail closed) |
