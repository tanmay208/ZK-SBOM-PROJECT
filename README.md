# ZK-SBOM Verify

Privacy-preserving software supply-chain security verification using **Noir** zero-knowledge proofs (`UltraPlonk` / Barretenberg) and **Poseidon** Sparse Merkle Trees.

Software **vendors** prove that a private Software Bill of Materials (SBOM) complies with an **admin**-approved security policy against a frozen, authoritative vulnerability snapshot — without disclosing component names, versions, or PURLs to **buyers**. Buyers independently verify proofs against public commitments ($R_{\text{SBOM}}$, $R_{\text{VulnDB}}$, $H_{\text{Policy}}$) and inspect issued certificates.

> **Compliance Boundary:** A valid proof establishes compliance against a specific approved vulnerability snapshot and policy — it does not prove software is free of all possible vulnerabilities or zero-days.

---

## Core Capabilities
- **Private SBOM Intake:** CycloneDX `1.4–1.6` JSON via UI/API (`application/json` or `multipart/form-data`), plus SPDX `2.2–2.3` JSON via API (`POST /api/v1/sbom/upload/spdx`).
- **Vulnerability Intelligence & VEX:** OSV/NVD/CSV ingestion, frozen authoritative snapshots with Poseidon SMT roots, scheduled sync, and VEX statements.
- **Policy Engine:** Admin-managed compliance policies with cryptographic hashing (V1) and 7-field V2 policy commitment binding.
- **Zero-Knowledge Proving (V1 & V2):**
  - **V1 (`1.0`, frozen):** Fixed depth-10 (`1,024` max components, `32` chunks × `8` segments = `256` proofs).
  - **V2 (`2.0`, dynamic-depth):** Explicit `protocol_version` dispatch across `d5` (`32`), `d7` (`128`), `d10` (`1,024`), and `d12` (`4,096`) with zero implicit fallback.
- **Independent Verification & Certificates:** Manifest/VK/SHA-256 validation, Barretenberg verification (`bb verify`), revocable certificates, proof shares, and append-only audit logging.

## High-Level Architecture
```text
Browser (Next.js 16)
   └── Nginx API Gateway (docker/nginx.conf, 10 MiB body limit)
          ├── sbom-service (:8000)            # Private vendor intake & commitments
          ├── vulnerability-service (:8001)   # Snapshots, advisories & VEX (+ scheduler worker)
          ├── policy-service (:8002)          # Security policy management
          ├── zkp-service (:8003)             # Proof job API & Redis dispatch (+ proving worker)
          └── verification-service (:8004)    # Verify, certs, auth, admin, metrics
                    ├── PostgreSQL 16/17 (Alembic rev 030, ENABLE + FORCE RLS)
                    └── Redis 7 (authenticated queue & atomic Lua rate limiting)
```

## Technology Stack
- **Frontend:** Next.js `16`, React `19`, TypeScript `5`, Tailwind CSS `v4`, TanStack Query
- **Backend:** Python `3.11+`, FastAPI, SQLAlchemy, Alembic (`001`–`030`), Pydantic, `cryptography` (DSSE/Ed25519)
- **Zero-Knowledge:** Noir `0.32.0` (`nargo`), Barretenberg `0.46.1` (`bb`), Poseidon BN254, 256-level SMT
- **Infrastructure:** PostgreSQL `16.15` (local) / `17.11` (Supabase), Redis `7`, Nginx, Docker Compose

## Repository Structure
```text
├── frontend/                  # Next.js web application
├── backend/                   # 5 FastAPI microservices, 2 workers, shared lib, Alembic 001..030
├── docker/                    # docker-compose.yml, docker-compose.local.yml, nginx.conf, Dockerfile.noir
├── MASTER_SEGMENT_32/         # Frozen V1 decomposed circuits & VKs
├── V2_CIRCUITS/               # Frozen V2 dynamic-depth circuits, ACIR JSONs, VKs & v2_manifest.json
├── circuits_dev/              # V1 dev profile circuit (max 8 components)
├── circuits_v2_vectors/       # Cross-language Noir 0.32.0 V2 test vectors
├── archive/                   # V1 proof ZIPs (proofs/), V2 runtime proofs (v2/, gitignored)
├── master_archive/            # Minimal retained historical evidence
├── scripts/                   # bootstrap.ps1, CI security/verification gates, vector & audit tools
├── docs/                      # Flat descriptive subsystem documentation
└── MASTER_PROJECT_CONTEXT/    # Single authoritative project & AI-agent knowledge base
```

## Quick Start & Verification
See [MASTER_PROJECT_CONTEXT/DEVELOPMENT_AND_SETUP.md](MASTER_PROJECT_CONTEXT/DEVELOPMENT_AND_SETUP.md) for full reproducible setup instructions.
```powershell
# Python dev/test dependencies (includes runtime requirements)
python -m pip install -r requirements-dev.txt

# Validate Compose files & start local stack (requires gitignored .env.local_dev + PG 16 rev 030)
docker compose --env-file .env.local_dev -f docker/docker-compose.local.yml config -q
docker compose --env-file .env.local_dev -f docker/docker-compose.local.yml up -d

# Start frontend (from frontend/)
npm ci; npm run dev

# Inspect project context snapshot
.\scripts\bootstrap.ps1
```

## Testing
```powershell
python scripts/ci_static_security_check.py
python scripts/ci_verify_headless.py --expected-alembic-head 030 --check-hashes
cd frontend; npm run typecheck; npm run lint; npm test
```
Full CI-safe vs live-infrastructure test guide: [MASTER_PROJECT_CONTEXT/TESTING_AND_VALIDATION.md](MASTER_PROJECT_CONTEXT/TESTING_AND_VALIDATION.md).

## Known Limitations
- **Upload / Intake Limits:** UI caps raw `.json` at **`8 MiB`** (JSON-escaped under the `10 MiB` gateway/API cap; direct `multipart/form-data` avoids escaping expansion). Both CycloneDX and SPDX HTTP intake hard-cap at **`1,024` components**, blocking V2 `d12` (`1,025–4,096`) via HTTP.
- **Demonstrated E2E Status:**
  - **V1 (`1.0`):** Verified E2E up to **`837` real components** (`1.88 MiB`, `256/256` segments, certified).
  - **V2 (`2.0`):** `d5` (`8/8` segs) and `d7` (`32/32` segs) verified E2E with `2` active components (padded). **`d10` (`1,024`) is `BLOCKED`**; **`d12` (`4,096`) is `NOT TESTED`**; real multi-worker V2 proving is `NOT TESTED`.
- **Production Readiness:** **Not established** — see [MASTER_PROJECT_CONTEXT/PROJECT_LIMITATIONS_AND_ROADMAP.md](MASTER_PROJECT_CONTEXT/PROJECT_LIMITATIONS_AND_ROADMAP.md).

## Documentation
- Authoritative Knowledge Base: [MASTER_PROJECT_CONTEXT/README.md](MASTER_PROJECT_CONTEXT/README.md)
- AI-Agent Rules: [MASTER_PROJECT_CONTEXT/AGENTS.md](MASTER_PROJECT_CONTEXT/AGENTS.md)
- Subsystem Documentation: [docs/DOCUMENTATION_INDEX.md](docs/DOCUMENTATION_INDEX.md)
