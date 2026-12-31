# AI Agent Instructions & Operational Rules

**Authoritative Knowledge Base:** [MASTER_PROJECT_CONTEXT/README.md](README.md)  
Run `.\scripts\bootstrap.ps1` from PowerShell to inspect repository context and state cleanly.

*(Relocated from repository root `AGENTS.md` in MP NEXT+2. Note: `frontend/AGENTS.md` and `frontend/CLAUDE.md` remain in `frontend/` because Next.js `next dev` auto-manages them for framework specifics only.)*

---

## Non-Negotiable Safety Rules
1. **Git Remote Restriction:** `newrepo` (`https://github.com/tanmay208/ZK-SBOM-PROJECT.git`) is the **ONLY** authorized push target. **NEVER push to `origin`.** Never force-push, rewrite Git history, run `git reset --hard`, `git clean -fd`, `git filter-repo`, BFG, or discard user changes.
2. **Explicit Authorization:** Require explicit user approval before commits, pushes, new migrations, container rebuilds/restarts, production deployments, or scope expansion.
3. **Database Preservation:** Both local `ZKP_SBOM_LOCAL_DEV` (PG `16.15`, `127.0.0.1:5433`) and hosted Supabase (PG `17.11`) are at Alembic revision **`030`**. Never run migrations, downgrades, `DROP`, `TRUNCATE`, or resets against canonical DBs without explicit approval.
4. **Cryptographic Preservation:** V1 (`MASTER_SEGMENT_32/`, `circuits_dev/`, `circuits_v2_vectors/`, `backend/shared/crypto/profile.json`, V1 VKs, proof `.zip` archives) and V2 (`V2_CIRCUITS/`, `v2_manifest.json` digest `14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9`, ACIR JSONs, VKs) are **frozen**. Never introduce implicit V1/V2 fallback, SP1, or RISC Zero. Always verify proofs with `bb verify` (`verified: 1`) and `validate_proof_for_spec`.
5. **Secrets & Privacy:** Never read, print, commit, or expose `.env`, `.env.local_dev`, `frontend/.env.local`, `REDIS_PASSWORD`, JWT/certificate keys, or DB passwords. Always run `gitleaks` on external audit reports.
6. **Security Controls:** Preserve 3-role RBAC (`vendor`, `buyer`, `admin`), `ENABLE + FORCE RLS`, all `7` least-privilege runtime DB roles, `15` `SECURITY DEFINER` functions owned by `zkp_security_owner` with pinned `search_path`, Redis `--requirepass` & atomic Lua rate limiting, default-empty DSSE `trusted_keys`/`trusted_builders`, append-only `public.audit_events`, and non-root `appuser` (`uid 10001`) containers with zero Docker socket access.
7. **Honesty & Accuracy:** Never claim V2 `d10` E2E passed, V2 `d12` E2E passed, real multi-worker Barretenberg V2 proving passed, or full production readiness unless backed by reproducible runtime evidence.
8. **Required Reading:** Before non-trivial changes, read the guides listed in [README.md](README.md).
9. **Execution Reporting:** For substantial tasks report: Baseline, Changes, Tests (exact counts & exit codes), Evidence, Findings, Residual Risks, Git Status, and Final Verdict.
