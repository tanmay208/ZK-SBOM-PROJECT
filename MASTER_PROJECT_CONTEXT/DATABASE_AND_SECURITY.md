# Database and Security Architecture

## Database State & Preservation
- **Local Canonical DB:** `ZKP_SBOM_LOCAL_DEV` — PostgreSQL `16.15`, `127.0.0.1:5433` (container `zkp_sbom_local_dev`, `max_connections = 100`), Alembic revision **`030`**.
- **Hosted Production Target:** Supabase — PostgreSQL `17.11`, Alembic revision **`030`** (off-limits without explicit owner approval).
- **Schema Highlights:**
  - `sbom`: `applications`, `sbom_uploads` (`raw_content text`, `component_count integer`), `components` (`name 512`, `version 128`, `purl 1024`), plus Migration `029` SPDX tables (`spdx_document_metadata`, `spdx_package_metadata`, `spdx_relationships`).
  - `vulnerability`: snapshots, normalized advisories, VEX (`vulnerability.vex_statements`, Migration `028`).
  - `policy`: versioned active compliance policies.
  - `zkp`: `proof_jobs`, `chunk_proof_sets` (`chk_chunk_index_bounds < 128`), `segment_proofs` (`chk_segment_index_bounds < 8`), plus Migration `030` `v2_job_commitments` (`active_component_count <= 4096`).
  - `verification`: requests, revocable certificates, proof shares.
  - `public`: users & append-only `audit_events`.
- **Pool Budget:** `DB_POOL_SIZE=2`, `DB_MAX_OVERFLOW=2` (`4` × `7` services = `28 <= 48` available under Supabase `60` budget with `12` reserved). Never use transaction pooler port `6543` for advisory-lock worker roles.

## RBAC, RLS & Least-Privilege Roles
- **3-Role RBAC:** `vendor`, `buyer`, `admin`.
- **RLS:** `ENABLE + FORCE ROW LEVEL SECURITY` on all application tables.
- **7 Runtime DB Roles:** `zkp_sbom_role`, `zkp_vuln_role`, `zkp_vuln_scheduler_role` (denied `vulnerability.vex_statements`), `zkp_policy_role`, `zkp_zkp_api_role`, `zkp_zkp_worker_role`, `zkp_verification_role`.
- **`15` `SECURITY DEFINER` functions** owned by `zkp_security_owner` with pinned `search_path`.

## Upload, API, IAM & Supply-Chain Controls
- **Request Size Limits:** Frontend UI `8 MiB` raw `.json` file; Nginx gateway & FastAPI `RequestSizeLimitMiddleware` `10 MiB` (`10,485,760` B, streaming body enforcement); DSSE/in-toto/SLSA provenance verifier `5 MiB` (`5,242,880` B).
- **Rate Limiting:** Redis-backed atomic Lua sliding windows (`fail_closed=True` on sensitive routes: `auth_login` `10/60s`, `auth_register` `10/60s`, `zkp_generate` `10/60s`, `sbom_upload` `20/60s`).
- **JWT & Cert Signing:** Strict issuer/audience/`kid` claim validation, dual-key verification support, in-memory frontend token transport (no `localStorage`/cookies for bearer tokens).
- **DSSE / Ed25519 Provenance:** Default-empty `trusted_keys` / `trusted_builders`; never trusts embedded envelope keys; verifies signature over canonical DSSEv1 PAE before setting `signer_identity_verified=True`.
- **Secret Protection:** Never read, print, commit, or expose `.env`, `.env.local_dev`, `frontend/.env.local`, `REDIS_PASSWORD`, JWT/certificate keys, or DB passwords. Confirm `.env*` secret files remain gitignored (`0` tracked secret files).
