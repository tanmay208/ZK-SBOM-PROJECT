# Project Overview and Current State

## Purpose & Trust Model
ZK-SBOM Verify enables software **vendors** to prove that a private Software Bill of Materials (CycloneDX `1.4–1.6` JSON via UI/API, or SPDX `2.2–2.3` JSON via API) complies with an **admin**-approved security policy against an **admin**-approved, frozen vulnerability intelligence snapshot — **without revealing** component names, versions, or PURLs to **buyers**. Buyers independently verify zero-knowledge proofs against public commitments ($R_{\text{SBOM}}$, $R_{\text{VulnDB}}$, $H_{\text{Policy}}$) and inspect issued verification certificates.

> **Compliance Boundary:** A valid proof establishes compliance against a specific approved vulnerability snapshot and policy. Never claim it proves software is free of all possible vulnerabilities or zero-days.

## Current Verified Baseline (2026-12-31)
- **Database Schema Head:** Alembic revision **`030`** (both local `ZKP_SBOM_LOCAL_DEV` PG `16.15` on `127.0.0.1:5433` and hosted Supabase PG `17.11`).
- **Published Main / Release Tag:** `wave-a-rc1` → `42ea834d4fa6d41e62e0d039d33736e3ceb64743` (`newrepo/main`, PR #8 merged, `17/17` hosted CI checks passing).
- **Active Branch:** `integration/role-consolidation-on-main` (HEAD `7369dbaca47a05d39ce199ef2e13cf1a1ab0e5a9`).
- **Running Local Stack:** `11/11` hardened project containers (`10/11` non-root + Nginx gateway allowlist; all `RO=true`, `CapDrop=[ALL]`, `no-new-privileges:true`).
- **MFAP Scorecard:** `MFAP-00/01/02/04/06/07/08` = `PASS`; `MFAP-03/05/09/10/11` = `CONDITIONAL` (residual exceptions `EX-01`–`EX-08` owner-accepted for Wave A governance — NOT full production readiness).

## Verified End-to-End Proof Evidence Matrix
| Workload / Protocol | Job ID | Active Components / Raw Size | Chunks / Segments | Verification & Cert | Status |
|---|---|---|---|---|---|
| **V1 legacy (`1.0`/`NULL`, fixed `d10`)** | `69ba5b3d-10fe-4f7b-9a23-4bfb4acd9987` | **`837` real components** (`1,974,911` B `bom.1.4.json`) | `32/32` chunks, `256/256` segs | `verified`, unrevoked cert | **PASS** |
| **V2 `d5` (`2.0`)** | `e2548cd5-4c36-4566-bd9b-d160cc8f2985` | `2` active comps (`453` B, padded `2..31`) | `1/1` chunk, `8/8` segs | `verified`, unrevoked cert | **PASS** |
| **V2 `d7` (`2.0`)** | `eff9f81e-d9da-45f3-891a-5352eaf54345` | `2` active comps (`453` B, padded `2..127`) | `4/4` chunks, `32/32` segs | `verified`, unrevoked cert | **PASS** *(topology verified; `128` real comps not tested)* |
| **V2 `d10` (`1,024` capacity)** | — | — | `32` chunks, `256` segs | — | **`BLOCKED`** *(host RAM / ~11.2h @ `1w`)* |
| **V2 `d12` (`4,096` capacity)** | — | — | `128` chunks, `1,024` segs | — | **`NOT TESTED`** *(also blocked at HTTP intake `1,024`)* |
| **Real multi-worker V2 `bb prove`** | — | — | — | — | **`NOT TESTED`** |
