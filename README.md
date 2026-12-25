# ZK-SBOM Verify — Privacy-Preserving Zero-Knowledge SBOM Verification

> [!IMPORTANT]
> **Authoritative Onboarding, Roadmap & State:**
> - **AI Agents & Contributors Start Here:** [MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md](MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md)
> - **Single Authoritative Roadmap:** [MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md](MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md)
> - **Current Project State (v2.0 — Post-MP82):** [MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md](MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md)
> - **Phase 5 Completion Summary:** [MASTER_PROJECT_CONTEXT/PHASE_5_COMPLETION_SUMMARY_MP83.md](MASTER_PROJECT_CONTEXT/PHASE_5_COMPLETION_SUMMARY_MP83.md)
> - **Operational Rules:** [AGENTS.md](AGENTS.md)

---

## 1. Project Overview
**ZK-SBOM Verify** enables a software **vendor** to prove in zero knowledge that a private Software Bill of Materials (SBOM) complies with an **admin**-approved security policy against an **admin**-approved, frozen vulnerability intelligence snapshot — without disclosing private component names, versions, or package URLs (`purl`) to **buyers** or third parties.

Buyers independently verify cryptographic proofs against public commitments (`global_sbom_root`, authoritative vulnerability SMT root, and policy commitment) and inspect verification certificates. A valid proof establishes compliance strictly against the committed snapshot and policy — never that software is free of all possible vulnerabilities.

**Current Status:** **`PHASE 5: PASS`** (all five Phase 5 workstreams WS1–WS5 completed and verified through MP82; non-blocking `LOW`/`INFO` hardening findings explicitly documented in §12).

---

## 2. Core Implemented Capabilities
- **SBOM Ingestion & Normalization:** CycloneDX and SPDX `2.2` / `2.3` JSON parsing with strict validation, deterministic normalization, and explicit reporting of unsupported SPDX fields (`backend/sbom_service/app/services/spdx_parser.py`).
- **Vulnerability Intelligence:** Multi-source adapters (`NVD`, `OSV`, `FIRST EPSS`, `CISA KEV`, `GitHub Advisory`, `GitLab Advisory`, `CSV Import`), snapshot diff/remediation, Two-Person Integrity lifecycle (`pending → approved → frozen → revoked`), and scheduled sync isolated under `zkp_vuln_scheduler_role`.
- **VEX Integration (WS3):** CycloneDX VEX and OpenVEX parsing, validation, deduplication, status normalization (preserving original status and justification), and safe linkage to `vulnerability.snapshot_vulnerabilities` via `vulnerability.vex_statements` (Alembic rev `028`).
- **Supply-Chain Provenance (WS5):** Fail-closed in-toto/SLSA provenance validation and **DSSE/Ed25519** signature verification (`cryptography==51.0.1`) with strict `5 MiB` serialized-byte limits across `bytes`, `str`, and `dict` inputs (`MP80-01` & `MP80-02` closed).
- **Policy Evaluation & Cryptographic Binding (WS2):** Canonical policy contracts (`policy_hash_v1` and 7-field `policy_commitment_v2` Poseidon binding).
- **Zero-Knowledge Proving & Verification (WS1):** Frozen V1 fixed-depth circuits (`MASTER_SEGMENT_32/`) and accepted V2 dynamic-depth circuits (`V2_CIRCUITS/`), explicit strict versioned dispatch (`version_dispatch.py`), Redis-backed durable worker queue, chunk checkpoints, and non-root in-container proving (`appuser`, `uid 10001`).
- **Security & Governance:** Consolidated 3-role RBAC (`vendor`, `buyer`, `admin`), PostgreSQL `ENABLE + FORCE RLS` (`20` tables, `7` least-privilege runtime roles), Redis authentication + atomic Lua sliding-window rate limiting, and append-only `public.audit_events`.
- **CI/CD Integration (WS4):** Blocking GitHub Actions workflow (`.github/workflows/ci.yml`) with dependency audit (`pip-audit`), AST static security check, headless Alembic/manifest/hash verification, and CI-safe backend test suite.

---

## 3. System Architecture
```text
Client / Next.js 16 Frontend (vendor | buyer | admin)
        │  HTTP (127.0.0.1:8000)
        ▼
  API Gateway (Nginx, pinned sha256 digest)
        ├── /api/v1/sbom, /api/v1/applications  ──▶ sbom-service (:8000)         [zkp_sbom_role, uid 10001]
        ├── /api/v1/vulnerability               ──▶ vulnerability-service (:8001)[zkp_vuln_role, uid 10001]
        │                                       └── vulnerability-worker         [zkp_vuln_scheduler_role, uid 10001]
        ├── /api/v1/policy                      ──▶ policy-service (:8002)       [zkp_policy_role, uid 10001]
        ├── /api/v1/zkp                         ──▶ zkp-service (:8003)          [zkp_zkp_api_role, uid 10001]
        │                                       └── zkp-worker                   [zkp_zkp_worker_role, uid 10001, /opt/nargo, /opt/bb, :ro CRS]
        └── /api/v1/verification, /auth,        ──▶ verification-service (:8004) [zkp_verification_role, uid 10001]
            /admin, /metrics, /health

Shared Infrastructure:
  - PostgreSQL 16.15 (`zkp_sbom_local_dev`, 127.0.0.1:5433, DB `ZKP_SBOM_LOCAL_DEV`, Alembic rev `028`, 20 ENABLE+FORCE RLS tables)
  - Redis 7 (`zkp_sbom_local_redis`, 127.0.0.1:6379, pinned sha256 digest, `--requirepass` authentication)
```

---

## 4. Cryptographic Architecture & V2 Package Inventory
- **Toolchain:** Noir `0.32.0`, Barretenberg `0.46.1` (non-root `/opt/nargo/bin/nargo` and `/opt/bb/bb` inside `zkp-worker` and `/opt/bb/bb` inside `verification-service`).
- **Proof-Size Formula:** `(32 * num_public_inputs) + 2144` bytes.
- **Frozen V1 (`MASTER_SEGMENT_32/`):** Depth-10 fixed SBOM tree (`1,024` padded leaves); `5/4/3` public inputs → `2,304` / `2,272` / `2,240` bytes.
- **Accepted V2 (`V2_CIRCUITS/`, manifest digest `14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9`):**

| Segment Package | Role | Depth Class | Component Capacity | Public Inputs | Proof Size (B) |
| --- | --- | :---: | ---: | :---: | ---: |
| `segment_init_v2_d5` | `init` | `5` | `32` | `8` | `2,400` |
| `segment_init_v2_d7` | `init` | `7` | `128` | `8` | `2,400` |
| `segment_init_v2_d10` | `init` | `10` | `1,024` | `8` | `2,400` |
| `segment_init_v2_d12` | `init` | `12` | `4,096` | `8` | `2,400` |
| `segment_mid_v2` | `mid` | N/A | N/A (32-step SMT) | `5` | `2,304` |
| `segment_final_v2` | `final` | N/A | N/A (32-step SMT) | `4` | `2,272` |

- **Strict Version Dispatch:** `backend/shared/crypto/version_dispatch.py` enforces explicit `protocol_version` (`"1.0"` or `"2.0"`), validates ACIR/VK SHA-256 hashes and manifest digests, rejects cross-version proof/VK combinations, and **never** falls back between V1 and V2.
- **In-Container Non-Root Execution (MP82):** `backend/zkp_service/app/services/v2_prover_service.py` executes `nargo execute` → `bb prove` → `bb verify` directly inside `zkp-worker` (`uid 10001`) using `:ro` `/V2_CIRCUITS`, `:ro` `/opt/bb-crs/{init,segment}`, writable temp dirs, and atomic proof persistence under `/archive/v2/<job_id>/` (no nested Docker, no Docker socket).
- **Off-Circuit Responsibilities:** Full chunk coverage, cross-segment chaining, canonical ordering, snapshot freezing, and advisory sorting/deduplication remain `verification_service` responsibilities (not independently proven by a single segment proof).

---

## 5. Security Architecture (Verified Controls)
- **PostgreSQL Isolation:** `ENABLE + FORCE ROW LEVEL SECURITY` on `20/20` application tables; `7` non-superuser, non-`BYPASSRLS` runtime roles (`0` role memberships); `15` `SECURITY DEFINER` functions owned by `NOLOGIN` `zkp_security_owner` with pinned `search_path=pg_catalog, public, app_security`; `zkp_vuln_scheduler_role` denied access to `vulnerability.vex_statements`; append-only `public.audit_events` (`trg_audit_events_immutable`).
- **Authentication & RBAC:** `HS256` pinned JWTs, `bcrypt` (12 rounds), dummy bcrypt timing mitigation, `iat` & `user.updated_at` revocation check, and `3`-role RBAC (`vendor`, `buyer`, `admin`). In-memory bearer token transport in `frontend/src/api/authTransport.ts`.
- **API & Runtime Controls:** `10 MB` streamed request-body limit (`RequestSizeLimitMiddleware`), security headers middleware, log redaction (`SecurityAwareFilter`), Redis `--requirepass` authentication, atomic Redis Lua sliding-window rate limiting (`fail_closed=True` on sensitive routes), immutable `sha256:` image digests for `redis` and `nginx`, localhost gateway binding (`127.0.0.1:8000`), and non-root `appuser` (`uid 10001`) across all 7 app/worker containers.
- **Secret Protection:** Zero tracked `.env` files, zero secret pattern hits in tracked files, and startup fail-closed config validation (`validate_config()`).

*(Note: This reflects verified implementation controls and audit checks, not a claim of absolute security or complete third-party penetration testing.)*

---

## 6. Supply-Chain Support & Provenance Scope
- **SPDX:** `SPDX-2.2` and `SPDX-2.3` JSON with strict identifier/relationship validation and explicit unsupported-field preservation (`10 MiB` cap).
- **VEX:** CycloneDX VEX and OpenVEX linked safely to `vulnerability.snapshot_vulnerabilities` without mutating frozen vulnerability facts (`5 MiB` cap).
- **DSSE/Ed25519:** Strict PAE + Ed25519 signature verification (`cryptography==51.0.1`), default-empty `trusted_keys`/`trusted_builders`, never trusts embedded public keys, sets `signer_identity_verified=True` only after cryptographic verification succeeds (`MP80-01`), and enforces a deterministic `5 MiB` serialized-byte limit across `bytes`, `str`, and `dict` inputs (`MP80-02`).
- **Explicit Limitation:** Full **Sigstore / Fulcio / Rekor** keyless OIDC and transparency-log verification is **not** implemented (`MP80-08`).

---

## 7. Technology Stack (Verified)
- **Backend:** Python `3.11` (containers) / `3.12` (CI & venv), FastAPI `0.168.4`, Starlette `1.11.2`, Pydantic `2.10.4`, SQLAlchemy `2.0.36`, Alembic `1.14.1`, `psycopg2-binary==2.9.10`, `PyJWT==2.15.1`, `bcrypt==5.0.0`, `cryptography==51.0.1`, `redis==8.2.1`, `httpx==0.28.1` (`vulnerability-service` & `verification-service`), `uvicorn[standard]==0.34.0`.
- **Testing & Audit:** `pytest==9.0.3`, `pip-audit`.
- **Frontend:** Next.js `16` (App Router), React `19`, TypeScript.
- **Cryptography:** Noir `0.32.0`, Barretenberg `0.46.1`, BN254 Poseidon sponge.
- **Infrastructure:** PostgreSQL `16.15` (`postgres:16-alpine`), Redis `7` (`sha256:` pinned), Nginx (`sha256:` pinned), Docker Compose.

---

## 8. Repository Structure
```text
.
├── MASTER_PROJECT_CONTEXT/   # Authoritative context, roadmap, state (v2.0), Phase 5 summary & archives
├── backend/                  # 5 FastAPI services, 2 workers, shared security/crypto, Alembic 001–028
├── frontend/                 # Next.js 16 App Router UI (vendor, buyer, admin)
├── MASTER_SEGMENT_32/        # Frozen V1 Noir segment circuits (init, mid, final)
├── V2_CIRCUITS/              # Accepted V2 dynamic-depth Noir circuits, ACIR, VKs & v2_manifest.json
├── circuits_dev/             # V1 development circuit profile
├── circuits_v2_vectors/      # Cross-language Noir 0.32.0 V2 test vectors
├── archive/                  # Local runtime proof outputs (do not commit archive/v2/ outputs)
├── docs/                     # Subsystem documentation ([docs/README.md](docs/README.md))
├── docker/                   # Nginx reverse proxy config (docker/nginx.conf)
├── scripts/                  # CI static security, headless verify, crypto setup & DB inspection utilities
├── .github/workflows/ci.yml  # Blocking GitHub Actions CI pipeline
├── docker-compose.local.yml  # Hardened local development topology (paired with .env.local_dev)
├── requirements.txt          # Pinned backend runtime dependencies
└── requirements-dev.txt      # Pinned development/test dependencies
```

---

## 9. Installation & Local Setup
1. **Prerequisites:** Docker Desktop (with Compose v2), Python `3.12`, PowerShell, and pre-populated `.bb-crs` directories for V2 proving.
2. **Environment Configuration:** Copy `.env.local_dev.example` to `.env.local_dev` and populate cryptographically random values for `DB_PASSWORD`, per-service `DB_PASSWORD_*`, `JWT_SECRET_KEY`, `CERTIFICATE_SECRET_KEY`, and `REDIS_PASSWORD` (**never commit `.env.local_dev`**).
3. **Start Local Stack:**
   ```powershell
   docker compose --env-file .env.local_dev -f docker-compose.local.yml up -d
   ```
4. **Health Check (localhost only):**
   ```powershell
   Invoke-WebRequest http://127.0.0.1:8000/api/v1/health -UseBasicParsing
   ```
5. **Inspect Baseline Snapshot:** `.\bootstrap.ps1`

---

## 10. Development, Testing & Verification Commands
```powershell
# Static AST security check & headless integrity check
python scripts/ci_static_security_check.py
python scripts/ci_verify_headless.py --expected-alembic-head 028 --check-hashes

# Dependency audits
pip check
pip-audit -r requirements.txt
pip-audit -r requirements-dev.txt

# Backend tests (from backend/)
python -m pytest shared/tests/test_version_dispatch.py shared/tests/test_role_separation_and_security.py shared/tests/test_startup_validation.py -q
python -m pytest shared/tests/test_stage3_security.py zkp_service/tests/test_mp82_v2_runtime_integration.py -q
python -m pytest sbom_service/tests/test_spdx_and_provenance.py vulnerability_service/tests/test_vex_integration.py -q
```
*(MP82 total verified passing: `398 passed, 0 failed, 0 errors`, including `10/10` live-infra `test_phase3b_ratelimit_and_audit.py` on authenticated Redis + isolated disposable PostgreSQL `16` rev `021`.)*

---

## 11. CI/CD
`.github/workflows/ci.yml` runs 5 SHA-pinned, least-privilege (`contents: read`) blocking jobs:
1. Repository Hygiene & Python Syntax
2. Backend CI-Safe Unit & Regression Tests
3. Alembic Head (`028`) & Headless V1/V2 Verification
4. AST Static Security Analysis (`findings=0`)
5. Blocking Dependency Vulnerability Audit (`pip-audit -r requirements.txt`)

- Historical green run on `fbc9f5a4b02ba1dd764cdf095c0631942c6efb04`: **`51112983579`** (`5/5` jobs `success`).
- New commits pushed to `newrepo` trigger a fresh CI run; verify the latest status in GitHub Actions after pushing.

---

## 12. Known Limitations & Deferred Findings (MP80–MP82)
- **`MP80-03` (`LOW`, deferred):** HS256 JWTs do not yet enforce `iss`/`aud`, `kid` rotation, or per-token `jti` revocation (revocation uses `user.updated_at`).
- **`MP80-04` (`LOW`, deferred):** `redis`, `api-gateway`, and `zkp_sbom_local_dev` run with default container `uid=0`; `cap_drop: [ALL]`, `read_only: true`, and memory/CPU limits on `redis`/`api-gateway` are not yet applied.
- **`MP80-05` (`LOW`, deferred):** `docker/nginx.conf` omits `server_tokens off;` and gateway-level security response headers (backend middleware sets API headers).
- **`MP80-08` (`INFO`):** DSSE/Ed25519 uses static trusted keys (not Sigstore/Fulcio/Rekor keyless verification).
- **`MP80-09` (`INFO`):** `ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24` constant vs `15`-minute default in `create_access_token`.
- **`MP80-10` (`INFO`):** Default tuple literal `()` for `Mapping`-typed `trusted_keys` parameter in `provenance_verifier.py`.
- **V2 Live Compose Proof Scope:** Full live Compose non-root worker E2E was re-executed for depth-5 (`segment_init_v2_d5`) in MP82 (`2,400` B, `verified: 1`). All six V2 packages were previously proven/verified in MP66.

---

## 13. Locked Five-Phase Roadmap Status
- **Phase 1 — V1 Proving Performance:** `IMPLEMENTED_AND_VERIFIED`
- **Phase 2 — Reliable Proving Infrastructure (2A/2B):** `IMPLEMENTED_AND_VERIFIED`
- **Phase 3 — Tenant Security & Operational Controls (3A/3B):** `IMPLEMENTED_AND_VERIFIED`
- **Phase 4 — Vulnerability Intelligence & Isolated Scheduler:** `IMPLEMENTED_AND_VERIFIED`
- **Phase 5 — Advanced Cryptography & Enterprise Readiness (WS1–WS5):** `PASS` *(completed through MP82; see [CURRENT_ROADMAP.md](MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md))*
