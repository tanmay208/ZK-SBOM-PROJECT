# System Architecture

## Clean Repository Layout (Post MP NEXT+2)
```text
E:\Main Project/
├── frontend/                        # Next.js 16 + React 19 + Tailwind CSS v4 UI
├── backend/
│   ├── alembic/                     # Linear migrations 001..030 (+ chain/staging tests)
│   ├── shared/                      # App factory, auth, config, RLS DB, rate limit, crypto helpers
│   ├── sbom_service/                # Vendor SBOM intake (CycloneDX + SPDX API), commitment & provenance
│   ├── vulnerability_service/       # CVE/OSV/NVD/CSV ingestion, VEX, snapshots, scheduler worker
│   ├── policy_service/              # Admin compliance policy management & hashing
│   ├── zkp_service/                 # Proof job API, Redis queue, advisory locks, V1/V2 proving worker
│   ├── verification_service/        # Proof verification, certificates, auth, admin, metrics, shares
│   └── scripts/                     # DB init/check/preflight helpers
├── docker/
│   ├── docker-compose.yml           # Production-oriented Compose (expose-only gateway)
│   ├── docker-compose.local.yml     # Local dev Compose (name: mainproject)
│   ├── nginx.conf                   # API gateway reverse proxy (client_max_body_size 10m)
│   └── Dockerfile.noir              # Noir/Barretenberg build image
├── MASTER_SEGMENT_32/               # FROZEN V1 decomposed 32-component circuits & VKs
├── V2_CIRCUITS/                     # FROZEN V2 dynamic-depth circuits, ACIR JSONs, VKs & v2_manifest.json
├── circuits_dev/                    # V1 dev profile circuit (max 8 components)
├── circuits_v2_vectors/             # Cross-language Noir 0.32.0 V2 test vectors
├── archive/                         # V1 proof ZIPs (proofs/), V2 runtime proofs (v2/, gitignored)
├── master_archive/                  # Minimal retained historical evidence (negative_tests_evidence.json)
├── scripts/                         # bootstrap.ps1, CI gates, headless verify, vector & audit tools
├── docs/                            # Flat descriptive documentation (19 files + DOCUMENTATION_INDEX.md)
└── MASTER_PROJECT_CONTEXT/          # Single authoritative project & AI-agent context (9 files)
```

## Microservices & Gateway Routing (`docker/nginx.conf`)
| Route Prefix | Target Service | Port | Data Boundary |
|---|---|---:|---|
| `/api/v1/sbom`, `/api/v1/applications` | `sbom-service` | `8000` | Vendor (Private) |
| `/api/v1/vulnerability` | `vulnerability-service` | `8001` | Mixed |
| `/api/v1/policy` | `policy-service` | `8002` | Buyer (Public) |
| `/api/v1/zkp` | `zkp-service` | `8003` | Mixed |
| `/api/v1/verification`, `/api/v1/auth`, `/api/v1/admin`, `/api/v1/metrics`, `/api/v1/health` | `verification-service` | `8004` | Buyer (Public) |

### Background Workers
- `vulnerability-worker`: Scheduled feed sync (`python -m vulnerability_service.app.worker`, DB role `zkp_vuln_scheduler_role`).
- `zkp-worker`: Consumes minimal job-ID messages from Redis (`zkp:proof_jobs`), holds PostgreSQL advisory locks, executes V1 (`ZKP_CHUNK_WORKERS=2`) or V2 (`V2_CHUNK_WORKERS` default `1`, clamped `[1, 8]`, `V2_EXECUTOR_MODE=local`, non-root `uid 10001`, zero Docker socket access).

## Container Hardening Profile (Local Dev Stack `11/11`)
All `7` app/worker containers run as `appuser` (`uid 10001`) with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`. PostgreSQL containers (`zkp_sbom_local_dev`, `mfap_env02_pg17_iso`) run as `70:70` (`RO=true`, `CapDrop=[ALL]`). Redis (`zkp_sbom_local_redis`) runs as `999:1000` (`RO=true`, `CapDrop=[ALL]`, `--requirepass`). Nginx gateway binds `127.0.0.1:8000` locally (`expose: 80` in production Compose; external TLS terminator required for production).
