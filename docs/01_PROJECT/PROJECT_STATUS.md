# Project Status

> **Authoritative Live State & Roadmap:** See [MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md](../../MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md) and [MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md](../../MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md).

## Current Implementation Summary
- **Phases 1–4 (`V1 Proving`, `Redis Worker & Checkpoints`, `RLS/Roles/Rate Limit/Audit`, `Vulnerability Intelligence & Isolated Scheduler`):** `IMPLEMENTED_AND_VERIFIED` on canonical local PostgreSQL `16.15` (`ZKP_SBOM_LOCAL_DEV`, `127.0.0.1:5433`, Alembic revision `026`) and Docker Compose (`docker-compose.local.yml`).
- **Phase 5 (`V2 Dynamic-Depth Circuits` — Stage 5C-1):** `IMPLEMENTED_NOT_FULLY_VERIFIED — CONDITIONAL PASS` (`V2_CIRCUITS/` `6/6` compiled via `nargo 0.32.0`, `24/24` V2 circuit-package Noir tests, `5/5` vector tests, `29/29` combined Python tests, `d5` witness solved; empirical `bb prove`/`verify` pending Stage 5C-2).

## Core Implemented Scope
- Next.js 16 App Router frontend (`vendor`, `buyer`, `admin` roles) with in-memory bearer authentication (`frontend/src/api/authTransport.ts`).
- Five FastAPI services (`sbom_service`, `vulnerability_service`, `policy_service`, `zkp_service`, `verification_service`) + two background workers (`zkp-worker`, `vulnerability-worker`).
- PostgreSQL persistence (`001`–`026`) with `ENABLE + FORCE RLS` across 7 least-privilege runtime DB roles.
- Frozen V1 Noir circuits ([MASTER_SEGMENT_32/](../../MASTER_SEGMENT_32/)) and staged V2 dynamic-depth circuits ([V2_CIRCUITS/](../../V2_CIRCUITS/)).

## Deferred / Production Boundaries
- Production cloud hosting, public HTTPS/TLS termination, external ingress, origin isolation, firewall controls, SSO/OAuth, and Phase 5 Workstreams 3–5 (VEX, CI/CD, SPDX) remain unprovisioned / deferred (see [DEPLOYMENT_TLS_BOUNDARY.md](../11_OPERATIONS/DEPLOYMENT_TLS_BOUNDARY.md) and [VALIDATION_AND_EVIDENCE.md](../08_VALIDATION/VALIDATION_AND_EVIDENCE.md)).
