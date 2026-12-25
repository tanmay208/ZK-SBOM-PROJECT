# Agent Instructions & Operational Rules

- **Project:** ZK-SBOM Verify — Privacy-Preserving Software Supply Chain Security
- **Workspace Root:** `E:\Main Project`
- **Primary GitHub Remote:** `newrepo` (`https://github.com/tanmay208/ZK-SBOM-PROJECT.git`) — **NEVER push to `origin`**
- **Active Branch:** `integration/role-consolidation-on-main`
- **Authoritative Onboarding Entry Point:** [MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md](MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md)
- **Single Authoritative Roadmap:** [MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md](MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md)
- **Active Project State (v2.0):** [MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md](MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md)
- **Phase 5 Closure Summary:** [MASTER_PROJECT_CONTEXT/PHASE_5_COMPLETION_SUMMARY_MP83.md](MASTER_PROJECT_CONTEXT/PHASE_5_COMPLETION_SUMMARY_MP83.md)

*(Note: `frontend/AGENTS.md` is auto-managed by Next.js and governs frontend framework specifics only; this root `AGENTS.md` is authoritative for all repository, security, cryptographic, database, and Git rules.)*

---

## 1. Mandatory Onboarding Sequence
Before proposing or executing any implementation, audit, cleanup, or deployment, inspect:
1. [MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md](MASTER_PROJECT_CONTEXT/AI_AGENT_START_HERE.md)
2. [MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md](MASTER_PROJECT_CONTEXT/CURRENT_PROJECT_STATE.md)
3. [MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md](MASTER_PROJECT_CONTEXT/CURRENT_ROADMAP.md)
4. [MASTER_PROJECT_CONTEXT/SECURITY_ARCHITECTURE.md](MASTER_PROJECT_CONTEXT/SECURITY_ARCHITECTURE.md)
5. [MASTER_PROJECT_CONTEXT/CRYPTOGRAPHIC_ARCHITECTURE.md](MASTER_PROJECT_CONTEXT/CRYPTOGRAPHIC_ARCHITECTURE.md)
6. [MASTER_PROJECT_CONTEXT/DEVELOPMENT_WORKFLOW_AND_GUARDRAILS.md](MASTER_PROJECT_CONTEXT/DEVELOPMENT_WORKFLOW_AND_GUARDRAILS.md)

To inspect repository state cleanly from PowerShell, run `.\bootstrap.ps1`.

---

## 2. Authoritative Architecture & Roadmap Baseline
- **Phases 1–4:** `IMPLEMENTED_AND_VERIFIED` and deployed locally (`ZKP_SBOM_LOCAL_DEV`, PG `16.15` on `127.0.0.1:5433`, Redis `7` authenticated on `127.0.0.1:6379`).
- **Phase 5 (WS1–WS5):** `PASS` (completed through MP82; Alembic rev **`028`**, `20` `ENABLE + FORCE RLS` tables, `vulnerability.vex_statements` live, V2 in-container non-root proving verified). Do not introduce SP1 or RISC Zero.
- **Microservices:** `api-gateway` (Nginx, `127.0.0.1:8000`), `sbom-service`, `vulnerability-service`, `vulnerability-worker`, `policy-service`, `zkp-service`, `zkp-worker`, `verification-service`. All 7 app/worker containers run as non-root `appuser` (`uid 10001`).

---

## 3. V1/V2 Cryptographic Preservation Rules
1. **V1 Frozen:** `MASTER_SEGMENT_32/`, `circuits_dev/`, `circuits_v2_vectors/`, V1 VKs, V1 proof formats (`2,304`/`2,272`/`2,240` bytes), V1 proof `.zip` archives, and historical certificates are **FROZEN**.
2. **V2 Strict Dispatch:** `backend/shared/crypto/version_dispatch.py` enforces explicit `protocol_version` (`"1.0"` or `"2.0"`). Never introduce implicit fallback between V1 and V2. Reject cross-version proof/VK/schema combinations.
3. **Manifest & Artifacts:** Preserve `V2_CIRCUITS/v2_manifest.json` (`manifest_digest: 14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9`), all 6 V2 packages (`segment_init_v2_d{5,7,10,12}`, `segment_mid_v2`, `segment_final_v2`), their ACIR JSONs, and VKs.
4. **Toolchain & Runtime:** Noir `0.32.0` (`/opt/nargo/bin/nargo`) and Barretenberg `0.46.1` (`/opt/bb/bb`). Proof size formula: `(32 * num_public_inputs) + 2144` bytes (`2,400` / `2,304` / `2,272` B for V2 `8/5/4` inputs).
5. **Non-Root In-Container Proving:** Execute V2 proving directly inside `zkp-worker` (`uid 10001`, `V2_EXECUTOR_MODE=local`) using read-only `/V2_CIRCUITS` and `/opt/bb-crs/{init,segment}`, writable temp dirs, and atomic persistence under `/archive/v2/<job_id>/`. Never grant Docker socket access to `zkp-worker`.
6. **Proof Verification:** Always run `bb verify` (`verified: 1`) and `validate_proof_for_spec`. Never equate witness generation, mocks, skipped tests, or expected sizes with verified proofs.

---

## 4. Database, Security & Secret Rules
1. **Canonical DB Preservation:** `ZKP_SBOM_LOCAL_DEV` (`127.0.0.1:5433`) is at Alembic rev **`028`**. Never run migrations, downgrades, `DROP`, `TRUNCATE`, resets, or destructive SQL against the canonical DB without explicit user approval. Use isolated disposable PostgreSQL containers for destructive/lifecycle tests.
2. **3-Role RBAC & RLS:** Preserve `vendor`/`buyer`/`admin` RBAC, `ENABLE + FORCE RLS` across all `20` application tables, all `7` least-privilege runtime roles (`zkp_vuln_scheduler_role` denied `vulnerability.vex_statements`), `15` `SECURITY DEFINER` functions owned by `zkp_security_owner` with pinned `search_path`, Redis `--requirepass`, atomic Lua rate limiting, and append-only `public.audit_events`.
3. **DSSE/Ed25519:** Keep default-empty `trusted_keys`/`trusted_builders`, never trust embedded envelope keys, set `signer_identity_verified=True` only after `pub.verify()` succeeds, and enforce `5 MiB` serialized-byte limits across `bytes`, `str`, and `dict`.
4. **Secret Protection:** Never read, print, commit, or expose `.env`, `.env.local_dev`, `REDIS_PASSWORD`, JWT/certificate keys, or DB passwords. Confirm `.env.local_dev` remains gitignored.

---

## 5. Git Workflow & Authorization Rules
1. **Remote Restriction:** **`newrepo` is the ONLY authorized push target.** NEVER push to `origin`.
2. **Safe Git Operations:** Never force-push, rewrite history, run `git reset --hard`, `git clean -fd`, or silently discard user changes.
3. **Staging Hygiene:** Always inspect `git status` and diffs first; stage explicitly; exclude `.env*`, secrets, `archive/v2/` runtime proofs, temporary witnesses, logs, venvs, caches, and external audit reports.
4. **Explicit Authorization:** Require explicit user approval before Git commits/pushes, new migrations, container rebuilds, or scope expansion unless expressly authorized in the current task.

---

## 6. Testing, Maintenance & Reporting Rules
- **Required Checks:** `scripts/ci_static_security_check.py` (`findings=0`), `scripts/ci_verify_headless.py --expected-alembic-head 028 --check-hashes`, `pip check`, `pip-audit -r requirements.txt`, `pip-audit -r requirements-dev.txt`, and relevant pytest suites (`test_spdx_and_provenance.py`, `test_vex_integration.py`, `test_version_dispatch.py`, `test_stage3_security.py`, `test_mp82_v2_runtime_integration.py`, `test_role_separation_and_security.py`, `test_startup_validation.py`).
- **Documentation Maintenance:** Update `README.md`, `MASTER_PROJECT_CONTEXT/`, and relevant architecture/security docs whenever material implementation changes occur.
- **Required Execution Report Format:** Every substantial task must report: Baseline, Changes, Tests (with exact pass/fail/skip/warning counts and exit codes), Evidence, Findings, Residual Risks, Git Status, and Final Verdict.
