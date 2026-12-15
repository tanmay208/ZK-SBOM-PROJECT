# Development Workflow & Mandatory Guardrails

Every AI agent and contributor operating in `E:\Main Project` MUST obey these non-negotiable rules:

1. **Inspect Before Modifying:** Verify actual source code, tests, Git state, and container/DB state before proposing or making changes.
2. **Primary Source of Truth:** Treat the current local repository (`E:\Main Project`) as the primary source of truth — never rely on stale memory or historical October 2026 docs when source disagrees.
3. **Read Specifications First:** Read relevant MP48/49/49A/51 specs and `MASTER_PROJECT_CONTEXT/` rules before editing cryptography, policies, schemas, or security code.
4. **Preserve V1 & Stage 5C-1 V2 Deliverables:** Never modify `MASTER_SEGMENT_32/`, `circuits_dev/`, `circuits_v2_vectors/`, V1 verification keys, V1 proof formats (`2,304`/`2,272`/`2,240` bytes), V1 archives, or historical certificates. Preserve `V2_CIRCUITS/*/target/*.json` as active Stage 5C-1 deliverables for Stage 5C-2 — never delete as build caches, move during cleanup, or regenerate unnecessarily without hash verification. Never silently fall back between V1 and V2.
5. **Preserve Security Controls & Protected Paths:** Preserve Phase 3 `ENABLE + FORCE RLS`, all 7 least-privilege runtime DB roles (including `zkp_vuln_scheduler_role` `session_user` isolation), 3-role RBAC (`vendor`, `buyer`, `admin`), Redis rate limiting, and immutable `public.audit_events`. Never delete or alter `.bin/`, `archive/proofs/*.zip`, `master_archive/`, `frontend/src/app/{certificates,proofs}/[id]/page.tsx`, or active frontend imports.
6. **Preserve Phase 2 Guarantees:** Preserve the Redis worker queue and Phase 2B chunk checkpoint validation.
7. **Preserve Phase 4 & V2 Soundness:** Preserve multi-source precedence, scheduler locking/isolation, and V2 leaf/policy soundness specs.
8. **No Forbidden Proving Systems:** Never introduce SP1, RISC Zero, or another proving system during Phase 5.
9. **Empirical Honesty:** Never fabricate test results, vector hashes, or timings, and never present witness solving or expected proof sizes (`2,400`/`2,304`/`2,272`B) as empirically measured proof validation. Report exact commands, pass/fail/skip counts, and unresolved risks separately.
10. **Strict Approval Boundaries:** Never start Stage 5C-2, run `bb prove`/`verify`/`write_vk`, apply Migration `027` or any DB migration, rebuild/recreate Docker containers, execute MP53 cleanup items (`scratch/`, `.cache/`, `dist/`, `archive/proofs/temp/`, `bootstrap.ps1` `CLN-04`, `AGENTS.md`, `README.md`, `docs/`), change the five-phase roadmap, modify Supabase or `.env*` secrets, or perform Git commit/push/reset without explicit user authorization.
