# Authoritative Project Roadmap — ZK-SBOM Verify

> **SINGLE AUTHORITATIVE ROADMAP:** This document (`MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md`) is the **only authoritative current project roadmap**. Historical October 2026 stages (`A → B → C → D → E → F → G`) are closed engineering history. Previous snapshot preserved at [archive_v1_mp64/CURRENT_ROADMAP_MP64.md](archive_v1_mp64/CURRENT_ROADMAP_MP64.md).

---

## Completed Historical Foundation (Closed October 2026)
- **Stages A–G & Master Prompts 1–9:** Initial V1 baseline, RBAC consolidation (`vendor`, `buyer`, `admin`), Next.js frontend, D7/D9 acceptance, gateway hardening, and repository doc consolidation (`107ba79`). Status: `IMPLEMENTED_AND_VERIFIED`.

---

## Five-Phase Project Roadmap

### Phase 1 — V1 Proving Performance `[IMPLEMENTED_AND_VERIFIED]`
- Bounded `ThreadPoolExecutor` (`ZKP_CHUNK_WORKERS`) chunk proving in `prover_service.py`.

### Phase 2 — Reliable Proving Infrastructure `[IMPLEMENTED_AND_VERIFIED]`
- **2A:** Durable Redis-backed proving queue (`zkp_service/app/core/queue.py`) & dedicated worker (`zkp_service/app/worker.py`).
- **2B:** Durable validated chunk checkpointing (`checkpoint.py`, Alembic rev `018`).

### Phase 3 — Tenant Security and Operational Controls `[IMPLEMENTED_AND_VERIFIED]`
- **3A:** PostgreSQL `ENABLE + FORCE RLS` across all schemas and least-privilege runtime roles (rev `019`, `021`).
- **3B:** Redis Lua distributed rate limiting (`shared/rate_limit.py`) & immutable durable `public.audit_events` (rev `020`). Live-verified `10/10` in MP82.

### Phase 4 — Vulnerability Intelligence `[IMPLEMENTED_AND_VERIFIED]`
- Multi-source external providers (`NVD`, `OSV`, `FIRST EPSS`, `CISA KEV`, `GitHub Advisory`, `GitLab Advisory` [`CONFIGURATION_MISSING` locally without token], `CSV Import`), snapshot diff/remediation, and dedicated `zkp_vuln_scheduler_role` isolated via PostgreSQL `session_user` (rev `022`–`026`).

### Phase 5 — Advanced Cryptography and Enterprise Readiness `[PASS — COMPLETED THROUGH MP82]`
All five approved Phase 5 workstreams are complete and verified (No SP1 or RISC Zero):

1. **Workstream 1 — V2 Dynamic-Depth Circuits & Runtime (`PASS`):**
   - `5A` (Specs MP48/49/49A), `5B` (MP50 helpers/manifest/vectors), `5C-1` (MP52 6 circuits), `5C-2` (MP65–MP67 VKs, proofs, `v2_manifest.json`), `5C-3` (MP68 Migration `027`), `5C-4` (MP69 `version_dispatch.py`), `5C-5` (MP70 Deployment), `MP71` (`V2ProverService`), `MP81` (non-root image proof), `MP82` (in-container `/opt/.*` executor + `:ro` CRS mounts + live Compose depth-5 E2E `verified: 1`).
2. **Workstream 2 — Full Cryptographic Policy Binding (`PASS`):**
   - 7-field `policy_commitment_v2` Poseidon binding & authenticated `sbom_leaf_v2`/`vuln_leaf_v2` verified across V2 circuits and backend tests.
3. **Workstream 3 — VEX Integration (`PASS`):**
   - Migration `028` deployed to canonical `ZKP_SBOM_LOCAL_DEV` (MP79 Stage E); `vulnerability.vex_statements` with `ENABLE + FORCE RLS` (`20` total RLS tables); CycloneDX VEX & OpenVEX parsing/linkage verified.
4. **Workstream 4 — CI/CD Integration (`PASS`):**
   - `.github/workflows/ci.yml` (`5/5` green on `fbc9f5a`, run `51112983579`), blocking `pip-audit`, AST static check (`findings=0`), headless verification (`028`, `check_hashes=True`).
5. **Workstream 5 — SPDX and Supply-Chain Provenance (`PASS`):**
   - SPDX `2.2`/`2.3` parser, fail-closed in-toto/SLSA validator, DSSE/Ed25519 verification (`cryptography==51.0.1`), `MP80-01` & `MP80-02` remediated in MP81 (`5/5` tests). *(Static trusted-key DSSE only; Sigstore/Fulcio/Rekor out of Phase 5 scope.)*

---

## Deferred / Next Approved Stage
- **Deferred Hardening (`LOW`/`INFO`):** `MP80-03` (JWT `iss`/`aud`/`kid`/`jti`), `MP80-04` (infra container `uid=0`, `cap_drop`, `read_only`, resource limits), `MP80-05` (Nginx `server_tokens off;` & gateway headers), `MP80-09`/`MP80-10` (minor cleanups).
- **Future Roadmap:** Next-generation frontend/scalability stage (not yet started; requires separate authorization).
