# Current Project State & AI Account Handoff Ledger (v2.0)

**Version:** `2.0` (MP83 Consolidation — supersedes archived [archive_v1_mp64/CURRENT_PROJECT_STATE_MP64.md](archive_v1_mp64/CURRENT_PROJECT_STATE_MP64.md))
**Last Verified:** 2026-12-25 (post-MP82)
**Git Branch:** `integration/role-consolidation-on-main` (primary remote: **`newrepo`** `https://github.com/tanmay208/ZK-SBOM-PROJECT.git` — **NEVER push to `origin`**)
**Canonical Local Database:** `zkp_sbom_local_dev` (`postgres:16-alpine`, `127.0.0.1:5433`, DB `ZKP_SBOM_LOCAL_DEV`, PG `16.15`) at Alembic revision **`028`** (`20` `ENABLE + FORCE RLS` tables)
**V2 Manifest Digest:** `14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9` (`6` segments, `check_hashes=True`)

---

## Status Matrix

| Area / Milestone | Status | Verified Evidence |
|---|---|---|
| **Original Stages A–G** | `IMPLEMENTED_AND_VERIFIED` | Historical foundation closed Oct 2026 |
| **Phase 1 — V1 Proving Performance** | `IMPLEMENTED_AND_VERIFIED` | Bounded `ThreadPoolExecutor` in `prover_service.py` |
| **Phase 2A/2B — Redis Worker & Checkpoints** | `IMPLEMENTED_AND_VERIFIED` | `zkp_service.app.worker`, authenticated Redis 7, rev `018`, `checkpoint.py` |
| **Phase 3A/3B — RLS, Roles, Rate Limit & Audit** | `IMPLEMENTED_AND_VERIFIED` | `20` `ENABLE + FORCE RLS` tables, `7` least-privilege roles, Redis Lua limiter, immutable `public.audit_events`, `test_phase3b_ratelimit_and_audit.py` `10/10` (MP82) |
| **Phase 4 — Vulnerability Intelligence & Isolated Scheduler** | `IMPLEMENTED_AND_VERIFIED` | `nvd`/`osv`/`epss`/`cisa_kev`/`github` live-validated; `zkp_vuln_scheduler_role` isolated via `session_user`, denied `vulnerability.vex_statements` |
| **Phase 5 — WS1 (V2 Circuits & Runtime, MP48–MP71, MP81–MP82)** | `PASS` | `6` packages, `v2_manifest.json` accepted, Migration `027`, strict `version_dispatch.py`, in-container non-root `execute_v2_segment_proof_local()` (`uid 10001`, `:ro` CRS), live Compose depth-5 proof `2,400` B (`verified: 1`) |
| **Phase 5 — WS2 (Cryptographic Policy Binding)** | `PASS` | 7-field `policy_commitment_v2` & `8/5/4` ABIs verified |
| **Phase 5 — WS3 (VEX Integration, MP72, MP79)** | `PASS` | Migration `028` live (`vulnerability.vex_statements`), RLS/grants verified, VEX tests passing |
| **Phase 5 — WS4 (CI/CD Integration, MP73, MP76–MP77)** | `PASS` | `.github/workflows/ci.yml` (`5/5` green on `fbc9f5a`, run `51112983579`), `findings=0`, `pip check` & `pip-audit` clean |
| **Phase 5 — WS5 (SPDX & DSSE/Ed25519, MP74, MP79, MP81)** | `PASS` | SPDX `2.2`/`2.3`, DSSE/Ed25519 (`cryptography==51.0.1`), `MP80-01` & `MP80-02` closed (`5/5` tests) |
| **MP79 — Security & Infrastructure Hardening** | `IMPLEMENTED_AND_VERIFIED` | Non-root `appuser` (`uid 10001`) across all 7 app/worker containers, Redis `--requirepass`, `127.0.0.1:8000`, `sha256:` image pins, `pytest==9.0.3`, Migration `028` deployed |
| **MP80 — Deep Forensic Security Audit** | `COMPLETE` | `0` Critical/High/Medium findings; `7 LOW`, `3 INFO` documented |
| **MP81 — DSSE Remediation & Non-Root Verification** | `IMPLEMENTED_AND_VERIFIED` | `MP80-01`, `MP80-02` closed; `MP80-06` verified safe; MP80 exit-1 resolved |
| **MP82 — Live Compose V2 E2E & Regression Closure** | `PASS` | `398/398` tests passing; live Compose `mainproject-zkp-worker-1` (`uid 10001`) depth-5 E2E `verified: 1` |

---

## Running Container Inventory (Post-MP82)
- `mainproject-sbom-service-1` (`healthy`, `uid 10001`, `zkp_sbom_role`)
- `mainproject-vulnerability-service-1` (`healthy`, `uid 10001`, `zkp_vuln_role`)
- `mainproject-vulnerability-worker-1` (`healthy`, `uid 10001`, `zkp_vuln_scheduler_role`)
- `mainproject-policy-service-1` (`healthy`, `uid 10001`, `zkp_policy_role`)
- `mainproject-zkp-service-1` (`healthy`, `uid 10001`, `zkp_zkp_api_role`)
- `mainproject-zkp-worker-1` (running, `uid 10001`, `zkp_zkp_worker_role`, `V2_EXECUTOR_MODE=local`, `:ro` `/opt/bb-crs/{init,segment}`, `:ro` `/V2_CIRCUITS`, `:rw` `/archive/v2`)
- `mainproject-verification-service-1` (`healthy`, `uid 10001`, `zkp_verification_role`, `httpx==0.28.1`)
- `zkp_sbom_local_redis` (`healthy`, `sha256:` pinned, `--requirepass`)
- `mainproject-api-gateway-1` (`healthy`, `sha256:` pinned, `127.0.0.1:8000`)
- `zkp_sbom_local_dev` (running, PG `16.15`, `127.0.0.1:5433`, rev `028`)

## Deferred Non-Blocking Limitations
- `MP80-03` (`LOW`): JWT `iss`/`aud`, `kid` rotation, `jti` denylist.
- `MP80-04` (`LOW`): Infrastructure container `uid=0`, `cap_drop: [ALL]`, `read_only: true`, limits on `redis`/`api-gateway`.
- `MP80-05` (`LOW`): Nginx `server_tokens off;` and gateway-level security headers.
- `MP80-08` (`INFO`): Static Ed25519 DSSE (not Sigstore/Fulcio/Rekor).
- `MP80-09` (`INFO`) / `MP80-10` (`INFO`): Minor constant/typing cleanups.
- `archive/v2/` holds local runtime proof evidence — **do not commit**.

## Next Authorized Stage
Phase 5 is **closed (`PASS`)**. Pending explicit user authorization for the next roadmap stage (e.g., frontend/scalability phase or optional deferred hardening `MP80-03/04/05`).
