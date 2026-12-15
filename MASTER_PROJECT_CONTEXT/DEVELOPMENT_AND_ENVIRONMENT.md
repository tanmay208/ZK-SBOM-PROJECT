# Technical Stack, Runtime Environment & Architecture Specification

- **Project:** Zero-Knowledge Verification for Software Supply Chain Security
- **Workspace Root:** `E:\Main Project`
- **Authoritative Onboarding:** [AI_AGENT_START_HERE.md](AI_AGENT_START_HERE.md)
- **Single Authoritative Roadmap:** [CURRENT_ROADMAP.md](CURRENT_ROADMAP.md)
- **Current Project State:** [CURRENT_PROJECT_STATE.md](CURRENT_PROJECT_STATE.md)
- **Document Status:** Canonical Technical Specification (Synced in Batch B)

---

## 1. Project Overview

### 1.1 Purpose and Principal Workflow
This platform enables privacy-preserving software supply-chain compliance verification. A software vendor proves that a Software Bill of Materials (CycloneDX SBOM) complies with an admin-approved security policy against an admin-approved, frozen vulnerability intelligence snapshot using Noir/Barretenberg zero-knowledge proofs.

The verification binds to three public cryptographic commitments:
1. $R_{\text{SBOM}}$: Merkle root commitment of the private SBOM component identities.
2. $R_{\text{VulnDB}}$: Sparse Merkle Tree (SMT) root commitment of the authoritative vulnerability intelligence snapshot.
3. $H_{\text{Policy}}$: Cryptographic hash commitment of the security policy rules.

A buyer independently verifies the zero-knowledge proof and consults an authorized verification certificate **without receiving, viewing, or leaking the supplier's private component inventory**.

### 1.2 Implemented Scope vs. Deferred Boundaries
- **Implemented Local Scope (Phases 1–4 Complete; Phase 5 Stage 5C-1 Conditional Pass):** 5 backend FastAPI microservices (`sbom_service`, `vulnerability_service`, `policy_service`, `zkp_service`, `verification_service`) + 2 background workers (`zkp-worker`, `vulnerability-worker`), Next.js 16 App Router frontend consolidated into 3 roles (`vendor`, `buyer`, `admin`), frozen V1 32-attribute decomposed SMT Noir circuits ([MASTER_SEGMENT_32/](../MASTER_SEGMENT_32/)), Stage 5C-1 dynamic-depth V2 circuits ([V2_CIRCUITS/](../V2_CIRCUITS/)), linear Alembic migrations `001` through `026`, PostgreSQL `ENABLE + FORCE RLS` across 7 least-privilege runtime DB roles, Redis 7 proving queue & distributed Lua rate limiting, append-only `public.audit_events`, and isolated `zkp_vuln_scheduler_role`.
- **Deferred / Conditional Scope:** Stage 5C-2..5C-5 (empirical `bb prove`/`verify` on V2 circuits, VKs, `v2_manifest.json`, Migration `027`, V2 prover/verifier dispatch), Workstreams 3–5 (VEX, CI/CD, SPDX), production cloud hosting, external HTTPS/TLS termination, ingress/load balancing, payment infrastructure, SSO/OAuth, and email verification.

---

## 2. Technology Stack Inventory

| Component / Layer | Technology | Version / Constraint | Responsibility | Reference Path |
| :--- | :--- | :--- | :--- | :--- |
| **V1 Circuits (Frozen)** | Noir | `0.32.0` | Frozen V1 SMT circuits (`init`, `mid`, `final`) | [MASTER_SEGMENT_32/segment_init_32/Nargo.toml](../MASTER_SEGMENT_32/segment_init_32/Nargo.toml) |
| **V2 Circuits (Stage 5C-1)** | Noir | `0.32.0` | Dynamic-depth V2 circuits (`d ∈ {5,7,10,12}`) + `shared_v2` | [V2_CIRCUITS/](../V2_CIRCUITS/) |
| **Proving Backend** | Barretenberg | `0.46.1` (`@aztec/bb.js`) | UltraPlonk proof generation & verification | [scripts/setup_crypto_runtime.ps1](../scripts/setup_crypto_runtime.ps1) |
| **Host Runtime Launcher** | Native C | PE launcher (`bb.exe`) | Local Windows CLI launcher | [scripts/bb_launcher.c](../scripts/bb_launcher.c) |
| **Elliptic Curve** | BN254 | $r \approx 2^{254}$ | Scalar field arithmetic & commitments | [backend/shared/crypto/poseidon_bn254.py](../backend/shared/crypto/poseidon_bn254.py) |
| **Hash Function** | Poseidon Sponge | BN254 ($t=2, t=3$) | Merkle hashing & policy digests | [backend/shared/crypto/](../backend/shared/crypto/) |
| **Backend Framework** | FastAPI | `0.115.6` | REST API service boundaries & middleware | [backend/shared/requirements.txt](../backend/shared/requirements.txt) |
| **ASGI Server** | Uvicorn | `0.34.0` | Async ASGI server | [backend/shared/requirements.txt](../backend/shared/requirements.txt) |
| **Data Validation** | Pydantic | `2.10.4` | Request/response schema validation | [backend/shared/requirements.txt](../backend/shared/requirements.txt) |
| **Database ORM** | SQLAlchemy | `2.0.36` | Multi-schema relational models | [backend/shared/requirements.txt](../backend/shared/requirements.txt) |
| **Database Driver** | psycopg2-binary | `2.9.10` | PostgreSQL connectivity | [backend/shared/requirements.txt](../backend/shared/requirements.txt) |
| **Database Engine** | PostgreSQL | `16.15` (`postgres:16-alpine`) | Canonical local DB `ZKP_SBOM_LOCAL_DEV` (`127.0.0.1:5433`, RLS enforced) | [docker-compose.local.yml](../docker-compose.local.yml) |
| **Cache & Queue** | Redis | `7-alpine` | Durable ZKP proving queue & Lua rate limiting (`127.0.0.1:6379`) | [docker-compose.local.yml](../docker-compose.local.yml) |
| **Database Migrations** | Alembic | `1.14.1` | Linear schema migrations (`001` through `026`) | [backend/alembic/env.py](../backend/alembic/env.py) |
| **Password Hashing** | bcrypt | `5.0.0` | User account password hashing | [backend/shared/requirements.txt](../backend/shared/requirements.txt) |
| **Token Authentication** | PyJWT | `2.12.1` | HS256 JWT bearer tokens | [backend/shared/requirements.txt](../backend/shared/requirements.txt) |
| **SBOM PURL Parser** | packageurl-python | `0.16.0` | PURL parsing & normalization | [backend/shared/requirements.txt](../backend/shared/requirements.txt) |
| **Environment Tooling** | python-dotenv | `1.2.3` | Local `.env.local_dev` CLI loading | [requirements.txt](../requirements.txt) |
| **Backend Testing** | pytest | `8.3.4` | Unit & integration test suite | [requirements-dev.txt](../requirements-dev.txt) |
| **HTTP Test Client** | httpx | `0.28.1` | Async/FastAPI integration client | [requirements-dev.txt](../requirements-dev.txt) |
| **Frontend Framework** | Next.js / React | `16.3.5` / `19.x` | App Router UI | [frontend/package.json](../frontend/package.json) |
| **Styling** | Tailwind / CSS | Slate light-first UI | Layout & design system | [frontend/src/app/globals.css](../frontend/src/app/globals.css) |
| **Reverse Proxy** | Nginx | `alpine` | Gateway routing `/api/v1/...` on `:8000` | [docker/nginx.conf](../docker/nginx.conf) |

---

## 3. Languages and Runtime Versions
- **Python Runtime:** Python `3.12.10` host `.venv/` / `3.11-slim` Docker service images.
- **Node.js Runtime:** Node.js `20.x` / `22.x` LTS (`npm` with `package-lock.json`).
- **Noir / Barretenberg Toolchain:** `nargo 0.32.0` + `bb 0.46.1` (pinned inside `mainproject-zkp-service-1` & `mainproject-zkp-worker-1`).

---

## 4. Python & Frontend Dependency Management
- [backend/shared/requirements.txt](../backend/shared/requirements.txt): Pinned core Python service dependencies.
- [requirements.txt](../requirements.txt): Root runtime manifest for migrations & local CLI tooling.
- [requirements-dev.txt](../requirements-dev.txt): Adds `pytest==8.3.4` and `httpx==0.28.1`.
- Frontend ([frontend/package.json](../frontend/package.json)): Next.js `16.x`, React `19.x`, TanStack React Query, in-memory bearer token transport ([frontend/src/api/authTransport.ts](../frontend/src/api/authTransport.ts)), protected by [RouteGuard.tsx](../frontend/src/auth/RouteGuard.tsx).

---

## 5. Local Database, RLS & Migration Chain (`001`–`026`)
- **Canonical Local Database:** Docker container `zkp_sbom_local_dev` (`postgres:16-alpine`), host `127.0.0.1:5433`, database `ZKP_SBOM_LOCAL_DEV`, current deployed Alembic revision **`026`**. Supabase (`5432`) and remote DBs are strictly off-limits without explicit authorization.
- **Schemas:** `public`, `app_security`, `sbom`, `vulnerability`, `policy`, `zkp`, `verification`.
- **Linear Revisions `001`–`026`:**
  - `001`–`017`: Core schemas, tenant isolation (`014`), auth lifecycle (`015`), D7 snapshot TTL (`016` — default 30d / 1h–365d), proof shares (`017`).
  - `018`: Chunk checkpoint metadata (`checkpoint_digest`, `verified_at`).
  - `019` & `021`: `ENABLE + FORCE RLS`, 6 least-privilege runtime DB roles, `users` RLS recursion fix.
  - `020`: Append-only `public.audit_events` (`trg_audit_events_immutable`).
  - `022`–`026`: Phase 4 vulnerability intelligence, EPSS/KEV enrichment, source configs, scheduled sync leases, dedicated `zkp_vuln_scheduler_role` isolated via `session_user` and `guard_vuln_source_scheduler_update()`.
- **Detailed Guide:** [DATABASE_AND_MIGRATION_GUIDE.md](DATABASE_AND_MIGRATION_GUIDE.md).

---

## 6. Container Infrastructure (`docker-compose.local.yml`)
Local Compose topology ([docker-compose.local.yml](../docker-compose.local.yml), always paired with `--env-file .env.local_dev`) runs `10` containers:
- Infrastructure: `zkp_sbom_local_dev` (PostgreSQL `16.15`, `127.0.0.1:5433`) and `zkp_sbom_local_redis` (Redis `7-alpine`, `127.0.0.1:6379`).
- Gateway: `mainproject-api-gateway-1` (`nginx:alpine`, host port `8000`).
- Services & Workers: `sbom-service`, `vulnerability-service`, `vulnerability-worker` (`zkp_vuln_scheduler_role`), `policy-service`, `zkp-service`, `zkp-worker`, `verification-service` ([backend/verification_service/](../backend/verification_service/)).
- Volume mounts: `./MASTER_SEGMENT_32/segment_*_32:/segment_*_32:ro`, `./circuits_dev:/circuits_dev:ro`, `./archive:/archive`.

---

## 7. Local Setup & Validation Commands
- **Context Bootstrap:** `.\bootstrap.ps1`
- **Host Crypto Shims:** `.\scripts\setup_crypto_runtime.ps1`
- **Env Template:** Copy placeholder variable names from [.env.local_dev.example](../.env.local_dev.example) into `.env.local_dev` using freshly generated local secrets (never expose or commit `.env*` secrets).
- **Exact Validation Procedures:** See [TESTING_AND_VALIDATION_GUIDE.md](TESTING_AND_VALIDATION_GUIDE.md) (including isolated DB safety warnings and sequential `shared_v2` Noir test invocation).

---

## 8. Authoritative Reference Index
| Purpose | File Path |
| :--- | :--- |
| **Onboarding Entry Point** | [AI_AGENT_START_HERE.md](AI_AGENT_START_HERE.md) |
| **Single Authoritative Roadmap** | [CURRENT_ROADMAP.md](CURRENT_ROADMAP.md) |
| **Current State & Freeze Ledger** | [CURRENT_PROJECT_STATE.md](CURRENT_PROJECT_STATE.md) |
| **Security Architecture & Rules** | [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md), [project_context/SECURITY_RULES.md](project_context/SECURITY_RULES.md) |
| **Cryptography Architecture & Rules** | [CRYPTOGRAPHIC_ARCHITECTURE.md](CRYPTOGRAPHIC_ARCHITECTURE.md), [project_context/CRYPTOGRAPHY_RULES.md](project_context/CRYPTOGRAPHY_RULES.md) |
| **Phase 5 V2 Implementation Status** | [PHASE_5_V2_IMPLEMENTATION_STATUS.md](PHASE_5_V2_IMPLEMENTATION_STATUS.md) |
| **Testing & Validation Guide** | [TESTING_AND_VALIDATION_GUIDE.md](TESTING_AND_VALIDATION_GUIDE.md) |
| **Python / Frontend Manifests** | [requirements.txt](../requirements.txt), [requirements-dev.txt](../requirements-dev.txt), [frontend/package.json](../frontend/package.json) |
| **Compose & Gateway Config** | [docker-compose.yml](../docker-compose.yml), [docker-compose.local.yml](../docker-compose.local.yml), [docker/nginx.conf](../docker/nginx.conf) |
