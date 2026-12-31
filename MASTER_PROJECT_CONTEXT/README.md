# MASTER PROJECT CONTEXT — Index & Reading Guide

**Project:** ZK-SBOM Verify — Privacy-Preserving Software Supply Chain Security  
**Repository Root:** `E:\Main Project`  
**Authorized Push Remote:** `newrepo` (`https://github.com/tanmay208/ZK-SBOM-PROJECT.git`) — **NEVER push to `origin`**  
**Active Branch:** `integration/role-consolidation-on-main`  
**Latest Published Main / RC Tag:** `42ea834d4fa6d41e62e0d039d33736e3ceb64743` (`wave-a-rc1`)

`MASTER_PROJECT_CONTEXT/` is the **single authoritative knowledge and AI-agent onboarding directory** for ZK-SBOM Verify (consolidating and superseding prior scattered `AGENTS.md`, `AI_AGENT_START_HERE.md`, and `PROJECT_CONTEXT_FOR_AI_AGENTS/` files).

## Mandatory Reading Sequence

| # | Document | Purpose |
|---|---|---|
| 1 | [AGENTS.md](AGENTS.md) | Non-negotiable safety, Git, database, cryptographic, secret, and execution rules for AI agents |
| 2 | [PROJECT_OVERVIEW.md](PROJECT_OVERVIEW.md) | Product purpose, compliance boundary, verified status (rev `030`, `wave-a-rc1`), and E2E evidence matrix |
| 3 | [SYSTEM_ARCHITECTURE.md](SYSTEM_ARCHITECTURE.md) | Clean repository layout, frontend, Nginx gateway, 5 microservices + 2 workers, and `docker/` Compose structure |
| 4 | [CRYPTOGRAPHY_AND_CIRCUITS.md](CRYPTOGRAPHY_AND_CIRCUITS.md) | Frozen V1 vs V2 dynamic-depth circuits, strict dispatch, manifest digest, proof sizes, toolchain, and capacity matrix |
| 5 | [DATABASE_AND_SECURITY.md](DATABASE_AND_SECURITY.md) | PostgreSQL 16/17 rev `030`, 3-role RBAC, `ENABLE + FORCE RLS`, 7 roles, Redis auth/rate limiting, DSSE/Ed25519, secrets |
| 6 | [DEVELOPMENT_AND_SETUP.md](DEVELOPMENT_AND_SETUP.md) | Complete reproducible new-developer setup guide (OS, prerequisites, venv, deps, env templates, DB, Docker, health checks) |
| 7 | [TESTING_AND_VALIDATION.md](TESTING_AND_VALIDATION.md) | Frontend, backend, CI, static security, headless hash verification, and live-infrastructure test separation |
| 8 | [PROJECT_LIMITATIONS_AND_ROADMAP.md](PROJECT_LIMITATIONS_AND_ROADMAP.md) | Honest limitations (`CAP-GAP-01..07`), `EX-01..08`, scale status (`d10` `BLOCKED`, `d12` `NOT TESTED`), and archive notes |

## Bootstrap & Conflict Resolution
- Run `.\scripts\bootstrap.ps1` from PowerShell (works from repo root or any working directory).
- **Source of truth:** Inspect live repository files, Compose configs, database state, and test outputs first.
- **Subsystem references:** See [docs/DOCUMENTATION_INDEX.md](../docs/DOCUMENTATION_INDEX.md) for concise flat architecture, security, operations, and research docs.
- **Next.js auto-managed rules:** `frontend/AGENTS.md` and `frontend/CLAUDE.md` are maintained by `next dev` and govern Next.js framework specifics only.
