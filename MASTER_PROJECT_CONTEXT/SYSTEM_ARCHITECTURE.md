# System Architecture — ZK-SBOM Verify

**Authoritative Overview** (complements detailed legacy reference in [project_context/ARCHITECTURE.md](file:///E:/Main%20Project/MASTER_PROJECT_CONTEXT/project_context/ARCHITECTURE.md)).

## Service Topology (10 Local Docker Containers)
- **`mainproject-api-gateway-1`** (`nginx:alpine`, host port `8000`) — Routes `/api/v1/{applications,sboms,auth}`, `/api/v1/vulnerability`, `/api/v1/policies`, `/api/v1/zkp`, `/api/v1/verify` to backend FastAPI services.
- **Five Backend FastAPI Services + Two Background Workers:**
  1. `sbom-service` (`8000` internal, DB role `zkp_sbom_role`) — Applications, CycloneDX SBOM parsing, canonical component JSON, SBOM Merkle trees (`global_sbom_root`), private data owner.
  2. `vulnerability-service` (`8001` internal, DB role `zkp_vuln_role`) — Threat feed adapters (`NVD`, `OSV`, `EPSS`, `CISA KEV`, `GitHub`, `GitLab`, `CSV`), snapshot Two-Person Integrity (`pending -> approved -> frozen -> revoked`), `SnapshotVulnerability`, SMT building.
  3. `vulnerability-worker` (`python -m vulnerability_service.app.worker`, DB role **`zkp_vuln_scheduler_role`**) — System-owned scheduled feed synchronization, PG+Redis lease locks, crash recovery (`session_user` isolated).
  4. `policy-service` (`8002` internal, DB role `zkp_policy_role`) — Security policy CRUD, `PolicyContract` (`policy_hash_v1` & `policy_digest_v2`), revision management.
  5. `zkp-service` (`8003` internal, DB role `zkp_zkp_api_role`) — Enqueues `ProofJob` to Redis (`zkp:proof_jobs`), tracks status/chunk progress.
  6. `zkp-worker` (`python -m zkp_service.app.worker`, DB role `zkp_zkp_worker_role`) — Consumes Redis jobs, runs bounded `ThreadPoolExecutor` (`ZKP_CHUNK_WORKERS`) proving chunks, writes `ChunkProofSet` checkpoints, builds `.zip` proof archives (`archive/proofs/`).
  7. `verification-service` (`8004` internal, DB role `zkp_verification_role`) — Public verifier (`NoirVerifier`), proof-share authorization, certificate minting/revocation.
- **Infrastructure:** `zkp_sbom_local_dev` (`postgres:16-alpine`, `127.0.0.1:5433`, DB `ZKP_SBOM_LOCAL_DEV`, rev `026`) & `zkp_sbom_local_redis` (`redis:7-alpine`, `127.0.0.1:6379`).
- **Frontend (`frontend/`):** Next.js 16 / React 19 / TypeScript (`tsconfig.json` `@/* -> ./src/*`, App Router pages under `frontend/src/app/`, light-first UI, in-memory bearer token in `authTransport.ts`). Shut down unless explicitly started.
