# ZK-SBOM Verify — Privacy-Preserving Zero-Knowledge SBOM Verification

> [!IMPORTANT]
> **Authoritative Onboarding & Roadmap:**
> - **AI Agents & Contributors Start Here:** [MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md](MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md)
> - **Single Authoritative Roadmap:** [MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md](MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md)
> - **Current Project State & Verification Ledger:** [MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md](MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md)
> - **Operational Rules:** [AGENTS.md](AGENTS.md)

---

## 1. Overview
**ZK-SBOM Verify** enables a software **vendor** to prove in zero knowledge that a private CycloneDX Software Bill of Materials (SBOM) complies with an **admin**-approved security policy against an **admin**-approved, frozen vulnerability intelligence snapshot, without disclosing private component names, versions, or package URLs (`purl`) to **buyers** or third parties.

Buyers independently verify cryptographic proofs against three public commitments ($R_{\text{SBOM}}$, $R_{\text{VulnDB}}$, $H_{\text{Policy}}$) and inspect verification certificates. A valid proof establishes compliance strictly against the committed snapshot and policy—never that software is free of all possible vulnerabilities.

---

## 2. System Architecture & Consolidated 3-Role Model
- **Frontend (`frontend/`):** Next.js 16 (App Router) / React 19 / TypeScript UI with consolidated `vendor`, `buyer`, and `admin` workspaces and in-memory bearer token transport (`frontend/src/api/authTransport.ts`).
- **API Gateway (`docker/nginx.conf`):** Internal Nginx proxy on port `8000` routing requests to 5 FastAPI microservices:
  - `sbom-service` (`8001` external proxy / `8000` internal): CycloneDX SBOM parsing, canonical component JSON, SBOM Merkle root commitment (`global_sbom_root`).
  - `vulnerability-service` (`8002` internal) & **`vulnerability-worker`**: Multi-source threat feed adapters (`NVD`, `OSV`, `FIRST EPSS`, `CISA KEV`, `GitHub Advisory`, `GitLab Advisory`, `CSV Import`), Two-Person Integrity snapshot lifecycle (`pending -> approved -> frozen -> revoked`), SMT building, and scheduled feed sync under dedicated `zkp_vuln_scheduler_role` (`session_user` isolation).
  - `policy-service` (`8003` internal): Security policy rules, canonical contracts (`policy_hash_v1` & `policy_digest_v2`).
  - `zkp-service` (`8004` internal) & **`zkp-worker`**: Redis-backed proving queue (`zkp:proof_jobs`), bounded parallel chunk proving (`ThreadPoolExecutor`), chunk checkpoints, and proof `.zip` assembly (`archive/proofs/`).
  - `verification-service` (`8005` internal): Independent UltraPlonk proof verification (`NoirVerifier`), buyer share enforcement, and certificate issuance/revocation.
- **Data & Cache Layer:** Local PostgreSQL 16.15 (`zkp_sbom_local_dev`, `127.0.0.1:5433`, DB `ZKP_SBOM_LOCAL_DEV`, Alembic revisions `001`–`026`, `ENABLE + FORCE RLS` across 7 least-privilege runtime DB roles) and Redis 7 (`zkp_sbom_local_redis`, `127.0.0.1:6379`) providing distributed Lua rate limiting and proving job queues.

---

## 3. Cryptographic Architecture (`V1` Frozen + `V2` Stage 5C-1)
- **Toolchain:** Noir `0.32.0`, Barretenberg `0.46.1` (`@aztec/bb.js@0.46.1`), BN254 Poseidon sponge (`t=2, t=3`).
- **Frozen V1 Circuits ([MASTER_SEGMENT_32/](MASTER_SEGMENT_32/)):** Depth-10 SBOM Merkle tree (`1,024` padded leaves, `32` chunks × `8` SMT segments = `256` proofs/job; `2,304` / `2,272` / `2,240` B serialized).
- **Staged V2 Dynamic-Depth Circuits ([V2_CIRCUITS/](V2_CIRCUITS/), Stage 5C-1 `CONDITIONAL PASS`):** Compile-time depth classes `d ∈ {5, 7, 10, 12}` (`32..4,096` components), authenticated `sbom_leaf_v2` & `vuln_leaf_v2`, 7-field `policy_commitment_v2`, and `8/5/4` ABI (`bb prove`/`bb verify` pending Stage 5C-2). Cross-language vector tests live in [circuits_v2_vectors/](circuits_v2_vectors/).

---

## 4. Repository Layout
```text
.
├── MASTER_PROJECT_CONTEXT/   # Authoritative onboarding, roadmap, architecture, security & V2 status
├── backend/                  # 5 FastAPI services, 2 background workers, shared security/crypto, Alembic 001-026
├── frontend/                 # Next.js 16 App Router frontend (vendor, buyer, admin)
├── MASTER_SEGMENT_32/        # Frozen V1 Noir segment circuits (init, mid, final)
├── V2_CIRCUITS/              # Stage 5C-1 V2 dynamic-depth Noir circuits & compiled ACIR deliverables
├── circuits_dev/             # V1 development circuit profile
├── circuits_v2_vectors/      # Cross-language Noir 0.32.0 V2 test vectors
├── archive/                  # Active completed proof ZIP archives (archive/proofs/*.zip)
├── docs/                     # Structured project documentation ([docs/README.md](docs/README.md))
├── docker/                   # Nginx reverse proxy configuration
├── scripts/                  # Crypto runtime setup, native bb_launcher.c, DB & acceptance utilities
├── docker-compose.local.yml  # Local development container topology (paired with .env.local_dev)
├── docker-compose.yml        # Core application compose definition
├── bootstrap.ps1             # Session onboarding snapshot helper
└── .env.local_dev.example    # Placeholder-only local environment variable template
```

---

## 5. Quick Start & Validation Commands
- **Inspect Context Snapshot:** `.\bootstrap.ps1`
- **Setup Host Barretenberg Launchers (Windows):** `.\scripts\setup_crypto_runtime.ps1`
- **Local Containers:** `docker compose --env-file .env.local_dev -f docker-compose.local.yml up -d`
- **Backend Tests (from repo root):**
  ```powershell
  $env:PYTHONPATH = 'E:\Main Project\backend'
  & 'E:\Main Project\.venv\Scripts\python.exe' -m pytest backend/shared/tests/test_v2_crypto_foundation.py backend/zkp_service/tests/test_prover_service.py -q
  ```
  *(See [TESTING_AND_VALIDATION_GUIDE.md](MASTER_PROJECT_CONTEXT/TESTING_AND_VALIDATION_GUIDE.md) for isolated PostgreSQL and containerized Noir `0.32.0` test commands.)*
- **Frontend Checks (from `frontend/`):** `npm test`, `npx tsc --noEmit`, `npx eslint .`

---

## 6. Reference & Governance Links
- [AI Agent Onboarding Entry Point](MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md)
- [Authoritative Five-Phase Roadmap](MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md)
- [Environment & Tech Stack Guide](MASTER_PROJECT_CONTEXT/DEVELOPMENT_AND_ENVIRONMENT.md)
- [Structured Subsystem Docs Index](docs/README.md)
- [Security Architecture](MASTER_PROJECT_CONTEXT/SECURITY_ARCHITECTURE.md) & [Cryptographic Architecture](MASTER_PROJECT_CONTEXT/CRYPTOGRAPHIC_ARCHITECTURE.md)
