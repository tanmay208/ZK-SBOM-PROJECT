# ZK-SBOM Verify

**Privacy-Preserving Zero-Knowledge Software Bill of Materials (SBOM) Verification Platform**

---

## 1. Project Introduction

**ZK-SBOM Verify** is a software supply-chain security platform that enables software vendors to prove that their applications comply with security vulnerability policies **without disclosing private SBOM contents**. Using zero-knowledge proofs (Noir and Barretenberg over BN254), a vendor proves compliance against a frozen vulnerability intelligence snapshot and an administrator-approved security policy. Buyers and downstream consumers independently verify those cryptographic proofs and inspect signed verification certificates while never seeing component names, versions, dependency graphs, or package URLs (`purl`).

A valid proof attests compliance **strictly against the committed SBOM root, vulnerability snapshot root, and security policy**. It does not assert that software is free of unknown or undisclosed vulnerabilities.

---

## 2. Problem Statement

Modern software delivery requires organizations to verify that third-party and commercial applications do not contain unacceptable known vulnerabilities. Sharing a raw SBOM exposes proprietary architecture, internal library selections, licensing posture, and potential attack surface to external parties. Conversely, self-attested vendor spreadsheets lack cryptographic verifiability and rely on blind trust.

ZK-SBOM Verify addresses this tension by separating **private inventory data** from **public cryptographic compliance attestations**: vendors keep SBOMs confidential, administrators govern authoritative vulnerability snapshots and security policies, and buyers verify mathematical compliance independently.

---

## 3. Project Objectives

- **Confidential Compliance Verification:** Prove policy adherence over private CycloneDX and SPDX SBOMs without leaking component-level details to buyers.
- **Authoritative Vulnerability Grounding:** Evaluate SBOMs against normalized, deduplicated, administrator-frozen multi-source vulnerability snapshots enriched with EPSS and CISA KEV intelligence.
- **Cryptographic Integrity & Version Safety:** Enforce strict, fail-closed separation between V1 fixed-depth and V2 dynamic-depth proving circuits, manifest digests, verification keys, and public-input schemas.
- **Defense-in-Depth Multi-Tenant Isolation:** Isolate vendor, buyer, and administrator data at both the API layer (RBAC) and PostgreSQL layer (`ENABLE + FORCE ROW LEVEL SECURITY` with least-privilege runtime roles).
- **Supply-Chain Provenance Awareness:** Validate CycloneDX VEX / OpenVEX statements separately from authoritative vulnerability facts and verify static trusted-key DSSE/Ed25519 provenance envelopes.

---

## 4. Core Functionality & End-to-End Workflow

| Step | Stage | Actor / Automation |
| ---: | --- | --- |
| 1 | **SBOM Upload** | **Vendor** registers an application and uploads a CycloneDX or SPDX JSON SBOM. |
| 2 | **Validation & Normalization** | Automated (`sbom-service`): validates format, limits size, extracts PURLs/checksums/licenses, and normalizes components canonically. |
| 3 | **Vulnerability Intelligence Ingestion** | Automated (`vulnerability-worker` / `vulnerability-service`): ingests advisories from configured providers and normalizes records with field precedence. |
| 4 | **Snapshot Preparation** | **Admin** / `vulnerability-service`: builds a point-in-time vulnerability snapshot with Sparse Merkle Tree (SMT) commitment and optional EPSS/KEV enrichment. |
| 5 | **Snapshot Approval & Freezing** | **Admin** (governed lifecycle: `pending` → `approved` → `frozen` → `revoked`): locks the authoritative vulnerability root for proving. |
| 6 | **Security Policy Definition** | **Admin** (`policy-service`): defines maximum CVSS thresholds, coverage requirements, unscored-component rules, and ecosystem masks. |
| 7 | **Cryptographic Commitment Generation** | Automated: computes Poseidon/BN254 commitments for the SBOM tree, vulnerability SMT leaves, and policy parameters. |
| 8 | **Zero-Knowledge Proof Generation** | **Vendor** triggers; automated (`zkp-service` → Redis → `zkp-worker`): generates Noir witnesses and Barretenberg UltraPlonk proofs with chunk checkpointing and atomic archival. |
| 9 | **Proof Verification** | **Buyer** (via authorized share) or **Admin** (`verification-service`): verifies proofs cryptographically against public roots, verification keys, and manifest contracts. |
| 10 | **Buyer-Facing Results & Certificates** | Automated (`verification-service`): issues public verification results and revocable certificates exposing only aggregate compliance outcomes. |
| 11 | **Audit Recording** | Automated: records security-relevant lifecycle events in an append-only, trigger-protected PostgreSQL audit log. |

---

## 5. User Roles

The platform enforces a consolidated **three-role RBAC model**:

- **Vendor:** Registers applications, uploads private SBOMs, initiates zero-knowledge proof generation jobs, views job status and archived proofs, and manages buyer proof shares.
- **Buyer:** Accesses authorized vendor shares, triggers independent proof verification against public commitments, inspects verification certificates, and validates public certificate tokens. Cannot view private vendor SBOMs.
- **Admin:** Manages user accounts and lifecycle, governs security policies, configures vulnerability intelligence sources, approves/freezes/revokes vulnerability snapshots, manages VEX statements, inspects platform-wide aggregate metrics, and revokes certificates.

---

## 6. Features

- **SBOM Formats:** CycloneDX JSON and SPDX JSON (`2.2` and `2.3`) with deterministic normalization, checksum/PURL/supplier/license preservation, duplicate detection, relationship validation, and explicit reporting of unsupported SPDX fields.
- **Vulnerability Intelligence Providers:** NVD, OSV, FIRST EPSS, CISA KEV, GitHub Advisory, GitLab Advisory (when a token is configured), and CSV feed import.
- **Vulnerability Snapshots & Remediation:** Snapshot detail views, historical snapshot diffs, filtering/search, remediation intelligence, EPSS/KEV enrichment, and immutable frozen snapshots.
- **VEX Support:** CycloneDX VEX and OpenVEX parsing, strict format/status/justification validation, deterministic status normalization (preserving original values), deduplication, and safe linkage to snapshot vulnerabilities without mutating frozen vulnerability facts.
- **Policy Evaluation:** Canonical policy contracts binding CVSS limits, coverage minimums, unscored-vulnerability handling, and ecosystem bitmasks.
- **Zero-Knowledge Proving (V1 & V2):**
  - Frozen **V1** fixed-depth segmented circuits (`depth 10`, `1,024` padded leaves).
  - **V2** dynamic-depth circuits (`depth ∈ {5, 7, 10, 12}`, `32`–`4,096` components) with authenticated leaves and 7-field policy commitment.
- **Proof Verification & Certificates:** Independent Barretenberg verification, public certificate validation endpoints, buyer share authorization, and certificate revocation.
- **Supply-Chain Provenance:** in-toto / SLSA provenance validation and static trusted-key **DSSE/Ed25519** signature verification.
- **Asynchronous Queue & Background Workers:** Durable Redis-backed proving queue with retry/dead-letter handling, PostgreSQL advisory locking, chunk checkpoints, and a dedicated vulnerability scheduler worker.
- **Audit Logging & Observability:** Append-only PostgreSQL audit table (`public.audit_events`), correlation IDs, structured JSON logging, and private-data redaction.
- **CI/CD Security Gates:** Automated GitHub Actions pipeline with repository hygiene, unit/regression tests, headless integrity checks, AST static security analysis, and blocking dependency audits.

---

## 7. System Architecture

```mermaid
flowchart LR
    UI["Next.js 16 Frontend<br/>(vendor / buyer / admin)"] -->|HTTP 127.0.0.1:8000| GW["Nginx API Gateway"]

    GW -->|/api/v1/sbom, /applications| SBOM["sbom-service (:8000)"]
    GW -->|/api/v1/vulnerability| VULN["vulnerability-service (:8001)"]
    GW -->|/api/v1/policy| POL["policy-service (:8002)"]
    GW -->|/api/v1/zkp| ZKP["zkp-service (:8003)"]
    GW -->|/api/v1/verification, /auth, /admin, /metrics, /health| VER["verification-service (:8004)"]

    VULN -->|External HTTPS| FEEDS["NVD / OSV / EPSS / CISA KEV /<br/>GitHub / GitLab / CSV"]
    VWORKER["vulnerability-worker"] -->|Scheduled Sync| FEEDS
    VWORKER --> PG["PostgreSQL 16<br/>(RLS + 7 Runtime Roles)"]

    ZKP -->|Enqueue Job ID| REDIS["Redis 7<br/>(Auth + Lua Rate Limit)"]
    REDIS -->|Dequeue Job| ZWORKER["zkp-worker<br/>(uid 10001, non-root)"]
    ZWORKER -->|nargo 0.32.0 + bb 0.46.1| CIRCUITS["V1 / V2 Circuits & :ro CRS"]
    ZWORKER -->|Persist Proof| ARCH["/archive/v2"]

    VER -->|bb verify| CIRCUITS
    SBOM --> PG
    VULN --> PG
    POL --> PG
    ZKP --> PG
    ZWORKER --> PG
    VER --> PG

    SBOM --> REDIS
    VULN --> REDIS
    POL --> REDIS
    ZKP --> REDIS
    VER --> REDIS
```

The Nginx gateway terminates localhost requests (`127.0.0.1:8000`) and routes traffic strictly to five isolated FastAPI services. Background work runs in two dedicated workers (`vulnerability-worker` and `zkp-worker`). All seven application and worker containers run as non-root `appuser` (`uid 10001`).

---

## 8. Backend Services

| Service / Worker | Source Path | Internal Port | Runtime DB Role | Primary Responsibility |
| --- | --- | :---: | --- | --- |
| `sbom-service` | `backend/sbom_service/` | `8000` | `zkp_sbom_role` | Application registry, CycloneDX/SPDX parsing, component normalization, provenance checks, SBOM Merkle roots |
| `vulnerability-service` | `backend/vulnerability_service/` | `8001` | `zkp_vuln_role` | Multi-source advisory ingestion, enrichment, snapshot lifecycle, diff/remediation, VEX management |
| `vulnerability-worker` | `backend/vulnerability_service/app/worker.py` | — | `zkp_vuln_scheduler_role` | Lease-locked scheduled vulnerability synchronization (denied access to `vulnerability.vex_statements`) |
| `policy-service` | `backend/policy_service/` | `8002` | `zkp_policy_role` | Security policy CRUD, validation, canonical policy hashing/commitments |
| `zkp-service` | `backend/zkp_service/` | `8003` | `zkp_zkp_api_role` | Proof job submission, status queries, queue dispatch, proof archive access |
| `zkp-worker` | `backend/zkp_service/app/worker.py` | — | `zkp_zkp_worker_role` | Durable Redis job consumption, advisory locking, checkpointing, in-container non-root Noir/Barretenberg proving |
| `verification-service` | `backend/verification_service/` | `8004` | `zkp_verification_role` | Independent proof verification, auth/admin/metrics/health routing, buyer shares, certificate issuance/revocation |

---

## 9. Frontend

The web interface under `frontend/` is built with **Next.js `16.3.5`** (App Router), **React `19.2.8`**, **TypeScript `5`**, **Tailwind CSS `4`**, **TanStack React Query `5`**, and **shadcn / Base UI**. It provides role-scoped workspaces for `vendor`, `buyer`, and `admin` users. Bearer tokens are stored strictly in memory (`frontend/src/api/authTransport.ts`) rather than persistent browser storage.

---

## 10. Database

- **Engine:** PostgreSQL `16` (`postgres:16-alpine`), managed by **Alembic `1.14.1`** (current schema revision: **`028`**).
- **Logical Schemas:** `public`, `sbom`, `vulnerability`, `policy`, `zkp`, `verification`, and `app_security`.
- **Row-Level Security:** `ENABLE + FORCE ROW LEVEL SECURITY` across all **`20`** application tables.
- **Least-Privilege Roles:** `7` non-superuser, non-`BYPASSRLS` login roles (one per service/worker) with zero unexpected role memberships. Security-definer helper functions (`15` in `app_security`) are owned by `NOLOGIN` `zkp_security_owner` and explicitly pin `search_path=pg_catalog, public, app_security`.
- **Key Domain Tables:** `vulnerability.vulnerability_snapshots`, `vulnerability.snapshot_vulnerabilities`, `vulnerability.vex_statements` (isolated from authoritative vulnerability facts), `zkp.proof_jobs`, `zkp.chunk_proof_sets`, `zkp.segment_proofs`, `verification.verification_certificates`, and append-only `public.audit_events` protected by trigger `trg_audit_events_immutable`.

---

## 11. Cryptographic Architecture

- **Toolchain:** Noir **`0.32.0`** (`/opt/nargo/bin/nargo`) and Barretenberg **`0.46.1`** (`/opt/bb/bb`).
- **Primitives:** BN254 field, Poseidon hash sponge, UltraPlonk proof system, Sparse Merkle Trees (depth `256` for vulnerabilities).
- **Proof-Size Formula:** `(32 * num_public_inputs) + 2144` bytes.
- **Frozen V1 Circuits (`MASTER_SEGMENT_32/`):** Fixed depth-10 SBOM tree (`1,024` padded leaves), `5/4/3` public inputs → `2,304` / `2,272` / `2,240` bytes.
- **V2 Dynamic-Depth Circuits (`V2_CIRCUITS/`):**

| Package | Depth | Capacity | Public Inputs |
| --- | :---: | :---: | :---: |
| `segment_init_v2_d5` | `5` | `32` | `8` |
| `segment_init_v2_d7` | `7` | `128` | `8` |
| `segment_init_v2_d10` | `10` | `1024` | `8` |
| `segment_init_v2_d12` | `12` | `4096` | `8` |
| `segment_mid_v2` | N/A | 32-step SMT | `5` |
| `segment_final_v2` | N/A | 32-step SMT | `4` |

- **Manifest & Integrity:** `V2_CIRCUITS/v2_manifest.json` binds canonical JSON metadata, ACIR SHA-256 digests, verification-key SHA-256 digests, and expected/measured proof sizes (`2,400` / `2,304` / `2,272` bytes).
- **Explicit Version Dispatch:** `backend/shared/crypto/version_dispatch.py` requires explicit `protocol_version` (`"1.0"` or `"2.0"`), validates artifact hashes, rejects cross-version proof/VK/schema combinations, and **never** falls back implicitly between V1 and V2.
- **In-Container Non-Root Proving:** `zkp-worker` executes `nargo execute` → `bb prove` → `bb verify` directly as `appuser` (`uid 10001`) using read-only `/V2_CIRCUITS` and `/opt/bb-crs/{init,segment}` mounts, isolated writable temporary directories, and atomic proof persistence under `/archive/v2/<job_id>/`.
- **Off-Circuit Verification Responsibilities:** A single segment proof does **not** independently prove the entire job. The following invariants are enforced outside individual segment circuits by the backend verification service:
  - Full chunk coverage across all SBOM components.
  - Cross-segment chaining between `init`, `mid`, and `final` proofs.
  - Canonical component ordering.
  - Vulnerability snapshot freezing and immutability.
  - Advisory sorting and deduplication.

---

## 12. Security Architecture

- **RBAC & Authentication:** Server-side `vendor`/`buyer`/`admin` authorization; `HS256`-pinned JWTs (`PyJWT==2.15.1`) with required `exp`/`sub` claims, `iat` validation, and `user.updated_at` credential-change invalidation; `bcrypt` password hashing (12 rounds) with constant-time dummy verification for non-existent usernames.
- **Database Isolation:** `ENABLE + FORCE RLS` across all `20` application tables, transaction-scoped tenant context, and least-privilege runtime roles (`zkp_vuln_scheduler_role` denied VEX access).
- **Redis & Rate Limiting:** Redis `--requirepass` authentication and atomic Lua sliding-window rate limiters with HMAC-SHA256 hashed keys, explicit `TRUSTED_PROXIES` handling for `X-Forwarded-For`, and fail-closed HTTP `503` responses on security-sensitive endpoints during Redis outages.
- **API Hardening:** `10 MB` streamed request-body limit (`RequestSizeLimitMiddleware`), OWASP security response headers (`SecurityHeadersMiddleware`), and structured log redaction (`SecurityAwareFilter`) scrubbing PURLs, witness fields, Merkle/SMT paths, Bearer tokens, and JWT-shaped strings.
- **Audit Immutability:** Append-only `public.audit_events` guarded by a PostgreSQL trigger blocking updates and deletes.
- **Container & Supply-Chain Controls:** Non-root `appuser` (`uid 10001`) across all seven application/worker containers, pinned `sha256:` image digests for Redis and Nginx, localhost gateway binding (`127.0.0.1:8000`), startup fail-closed secret validation, blocking `pip-audit` scans, AST static security analysis, and strict V1/V2 version dispatch.

These controls enforce defense in depth; they do not constitute a guarantee of absolute security.

---

## 13. Supply-Chain Provenance

- **SBOM Formats:** CycloneDX JSON and SPDX `2.2` / `2.3` JSON (`10 MiB` limit).
- **VEX Formats:** CycloneDX VEX and OpenVEX (`5 MiB` limit), stored separately from frozen vulnerability intelligence.
- **in-toto / SLSA & DSSE/Ed25519:** `backend/sbom_service/app/services/provenance_verifier.py` validates in-toto statements (`v1` / `v0.1`) and SLSA provenance predicates (`v1` / `v0.2`), computes canonical DSSEv1 Pre-Authentication Encoding (PAE), and verifies Ed25519 signatures using `cryptography==51.0.1`.
  - Default `trusted_keys` and `trusted_builders` are **empty** (fail-closed).
  - Embedded public keys or certificates in incoming envelopes are never trusted.
  - `signer_identity_verified=True` is set **only** after Ed25519 signature verification succeeds.
  - A deterministic `5 MiB` serialized-byte limit applies consistently across `bytes`, `str`, and `dict` inputs prior to cryptographic processing.
  - Unsigned provenance statements report `unsigned_unverified` and never report `signature_verified=True`.
- **Keyless Verification Scope:** Static trusted-key **DSSE/Ed25519** verification is implemented. Full **Sigstore / Fulcio / Rekor** keyless OIDC and transparency-log verification is **not** implemented.

---

## 14. Technology Stack

- **Backend:** Python `3.11` (containers) / `3.12` (local/CI), FastAPI `0.168.4`, Starlette `1.11.2`, Pydantic `2.10.4`, SQLAlchemy `2.0.36`, Alembic `1.14.1`, `psycopg2-binary==2.9.10`, `PyJWT==2.15.1`, `bcrypt==5.0.0`, `cryptography==51.0.1`, `redis==8.2.1`, `httpx==0.28.1`, `packageurl-python==0.16.0`, `python-multipart==0.0.32`, `uvicorn[standard]==0.34.0`.
- **Frontend:** Next.js `16.3.5`, React `19.2.8`, TypeScript `5`, Tailwind CSS `4`, TanStack React Query `5`, ESLint `9`.
- **Database & Queue:** PostgreSQL `16` (`postgres:16-alpine`), Redis `7` (`sha256:` pinned).
- **Cryptography:** Noir `0.32.0`, Barretenberg `0.46.1`, BN254 / Poseidon.
- **Infrastructure:** Docker, Docker Compose, Nginx (`sha256:` pinned).
- **Testing & CI:** `pytest==9.0.3`, `tsx` (frontend tests), `pip-audit`, GitHub Actions.

---

## 15. Repository Structure

```text
.
├── backend/                  # FastAPI microservices, background workers, shared libraries, Alembic migrations (001–028)
├── frontend/                 # Next.js 16 App Router frontend (vendor, buyer, admin workspaces)
├── MASTER_SEGMENT_32/        # Frozen V1 Noir segment circuits (init, mid, final)
├── V2_CIRCUITS/              # V2 dynamic-depth Noir circuits, ACIR JSONs, VKs, and v2_manifest.json
├── circuits_dev/             # V1 development circuit profile
├── circuits_v2_vectors/      # Cross-language Noir 0.32.0 V2 test vectors
├── docs/                     # Structured subsystem documentation (see docs/DOCUMENTATION_INDEX.md)
├── docker/                   # Nginx API gateway configuration
├── scripts/                  # Static security checker, headless verifier, runtime setup & DB utilities
├── .github/                  # GitHub Actions CI workflow definitions
├── MASTER_PROJECT_CONTEXT/   # Supporting engineering documentation and technical specifications
├── docker-compose.local.yml  # Local development container topology
├── docker-compose.yml        # Core Compose definition
├── requirements.txt          # Pinned backend runtime dependencies
├── requirements-dev.txt      # Pinned development and test dependencies
└── .env.local_dev.example    # Placeholder-only local environment template
```

---

## 16. Installation & Setup

### Prerequisites
- Docker Desktop with Compose v2
- Python `3.12`
- Node.js `20+` (for frontend development)
- Pre-populated Barretenberg CRS directories (`bn254_g1.dat`, `bn254_g2.dat`) for V2 proving

### Local Setup
1. **Create environment file** from `.env.local_dev.example` as `.env.local_dev` and populate strong random values for all database passwords, `JWT_SECRET_KEY`, `CERTIFICATE_SECRET_KEY`, and `REDIS_PASSWORD` (**never commit `.env.local_dev`**).
2. **Start services:**
   ```bash
   docker compose --env-file .env.local_dev -f docker-compose.local.yml up -d
   ```
3. **Verify gateway health:**
   ```bash
   curl http://127.0.0.1:8000/api/v1/health
   ```
4. **Start frontend (optional):**
   ```bash
   cd frontend && npm install && npm run dev
   ```

---

## 17. Configuration

| Variable | Purpose |
| --- | --- |
| `ENVIRONMENT` | Runtime mode (`local_dev`, `production`, `stage_g`) controlling DB isolation rules |
| `DB_DRIVER`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_SSL_MODE` | PostgreSQL connection parameters |
| `DB_PASSWORD`, `DB_PASSWORD_*` | Per-service least-privilege database credentials (required; never commit) |
| `JWT_SECRET_KEY`, `CERTIFICATE_SECRET_KEY` | Distinct, strong signing secrets (validated fail-closed at startup) |
| `REDIS_PASSWORD`, `REDIS_URL` | Authenticated Redis connection for proving queue and distributed rate limiting |
| `TRUSTED_PROXIES` | Comma-separated proxy IPs permitted to supply `X-Forwarded-For` |
| `ZKP_QUEUE_NAME`, `ZKP_MAX_JOB_RETRIES`, `ZKP_CHUNK_WORKERS` | Proving queue and bounded concurrency settings |
| `ZKP_V2_RUNTIME_ENABLED`, `V2_EXECUTOR_MODE` | Enables in-container non-root V2 proving (`1` / `local`) |
| `V2_NARGO_BIN`, `V2_BB_BIN`, `V2_CIRCUITS_DIR` | Non-root toolchain and circuit paths (`/opt/nargo/bin/nargo`, `/opt/bb/bb`, `/V2_CIRCUITS`) |
| `V2_INIT_CRS_DIR`, `V2_SEGMENT_CRS_DIR`, `V2_ARCHIVE_DIR` | Read-only CRS mounts and writable proof archive path (`/archive/v2`) |
| `NVD_API_KEY`, `GITHUB_TOKEN`, `GITLAB_TOKEN` | Optional provider API tokens for vulnerability intelligence feeds |

---

## 18. API Access

All external requests pass through the Nginx API gateway at `http://127.0.0.1:8000`:

| Prefix | Target Service |
| --- | --- |
| `/api/v1/sbom`, `/api/v1/applications` | `sbom-service` (`:8000`) |
| `/api/v1/vulnerability` | `vulnerability-service` (`:8001`) |
| `/api/v1/policy` | `policy-service` (`:8002`) |
| `/api/v1/zkp` | `zkp-service` (`:8003`) |
| `/api/v1/verification`, `/api/v1/auth`, `/api/v1/admin`, `/api/v1/metrics`, `/api/v1/health` | `verification-service` (`:8004`) |

OpenAPI schemas are generated by each FastAPI service; see [docs/DOCUMENTATION_INDEX.md](docs/DOCUMENTATION_INDEX.md) for subsystem contracts.

---

## 19. Testing

```bash
# AST static security check
python scripts/ci_static_security_check.py

# Headless Alembic head, V2 manifest, and V1/V2 hash dispatch check
python scripts/ci_verify_headless.py --expected-alembic-head 028 --check-hashes

# Dependency integrity & vulnerability audits
pip check
pip-audit -r requirements.txt
pip-audit -r requirements-dev.txt

# Backend test suites (run from backend/)
python -m pytest shared/tests/test_version_dispatch.py shared/tests/test_role_separation_and_security.py shared/tests/test_startup_validation.py -q
python -m pytest shared/tests/test_stage3_security.py zkp_service/tests/test_mp82_v2_runtime_integration.py -q
python -m pytest sbom_service/tests/test_spdx_and_provenance.py vulnerability_service/tests/test_vex_integration.py -q

# Live-infrastructure Redis & PostgreSQL tests (requires authenticated Redis + isolated disposable PG)
python -m pytest shared/tests/test_phase3b_ratelimit_and_audit.py -v

# Frontend checks (run from frontend/)
npm test && npm run typecheck && npm run lint
```

---

## 20. CI/CD

GitHub Actions (`.github/workflows/ci.yml`) enforces five SHA-pinned, least-privilege (`contents: read`) blocking jobs:

1. **Repository Hygiene & Python Syntax:** Whitespace/conflict-marker check, secret `.env` tracking check, and `python -m compileall`.
2. **Backend CI-Safe Unit & Regression Tests:** Runs unit/regression suites across shared crypto, SPDX/provenance, VEX, staging guard, queue/worker, and verifier modules.
3. **Alembic Head & Headless V1/V2 Verification:** Verifies repository migration head (`028`), V2 manifest digest, and strict V1/V2 dispatch.
4. **AST Static Security Analysis:** Runs `scripts/ci_static_security_check.py` (must report `findings=0`).
5. **Dependency Vulnerability Audit:** Runs blocking `pip-audit -r requirements.txt`.

---

## 21. Limitations

- **Provenance Scope:** Static trusted-key DSSE/Ed25519 verification is supported; full Sigstore/Fulcio/Rekor keyless OIDC and transparency-log verification is not implemented.
- **JWT Lifecycle:** Symmetric HS256 JWTs do not currently enforce `iss`/`aud` claims, key-ID (`kid`) rotation, or per-token `jti` revocation lists (revocation uses `user.updated_at`).
- **Infrastructure Containers:** Application and worker containers run as non-root `uid 10001`, whereas Redis, Nginx, and PostgreSQL run with default container UIDs and without `cap_drop: [ALL]` or read-only root filesystems in the local Compose topology.
- **Gateway Headers:** Nginx does not yet set `server_tokens off;` or duplicate API security response headers at the proxy layer (backend middleware sets them on API responses).
- **Provider Availability:** GitLab Advisory sync requires a configured token; otherwise the source reports missing configuration locally.
- **Single-Segment Proof Boundary:** Full chunk coverage, cross-segment chaining, canonical ordering, snapshot freezing, and advisory sorting/deduplication are enforced by the verification service rather than inside a single segment circuit.

---

## 22. Contributing and Security Reporting

Contributions must preserve existing security invariants, least-privilege database roles, V1/V2 strict dispatch boundaries, and passing CI gates (`ci_static_security_check.py`, `ci_verify_headless.py`, `pip-audit`, and relevant pytest suites). Do not commit `.env*` files, credentials, private keys, or runtime proof outputs.

No standalone `SECURITY.md` or `CONTRIBUTING.md` file is currently defined in this repository. For security issues, report privately through the repository maintainer rather than opening a public issue containing exploit details or secrets.

---

## 23. License

No `LICENSE` file is currently present in this repository. All rights remain reserved by the repository owner until an explicit license is added.
