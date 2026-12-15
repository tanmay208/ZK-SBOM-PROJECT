# Project Overview — ZK-SBOM Verify

**Repository Root:** `E:\Main Project`
**Domain:** Privacy-Preserving Software Supply Chain Security (Zero-Knowledge Proofs + Vulnerability Intelligence)

---

## Core Capabilities & Actor Model
ZK-SBOM separates private SBOM data from public cryptographic compliance attestations across three strictly enforced roles:
1. **`vendor`:** Registers applications, uploads CycloneDX SBOMs (`sbom_service`), computes canonical component Poseidon hashes & SBOM Merkle roots (`global_sbom_root`), initiates ZKP jobs (`zkp_service`), and manages buyer proof shares.
2. **`buyer`:** Accesses authorized vendor shares, triggers independent UltraPlonk verification (`verification_service`) against public roots (`sbom_root`, `vulnerability_db_root`, `policy_hash`), and views verification certificates.
3. **`admin`:** Manages platform users, security policies (`policy_service`), external vulnerability feeds (`NVD`, `OSV`, `FIRST EPSS`, `CISA KEV`, `GitHub Advisory`, `GitLab Advisory`, `CSV Import`), Two-Person Integrity snapshot approval/freezing, and certificate revocation.

## Cryptographic Compliance Claim
- **V1 (`MASTER_SEGMENT_32/`):** Proves in zero knowledge that all `1,024` padded leaves in `global_sbom_root` have authenticated CVSS scores `<= policy_max_cvss` against the 256-level vulnerability SMT `vulnerability_db_root`, matching `policy_hash_v1 = Poseidon_1([policy_max_cvss])`.
- **V2 (`V2_CIRCUITS/` — in staged Phase 5 development):** Adds compile-time depth classes `d ∈ {5, 7, 10, 12}` (`32..4,096` components), authenticated `sbom_leaf_v2` & aggregate `vuln_leaf_v2` (binding `max_cvss`, `has_unscored`, `eco_bit`, and sorted `vuln_set_commit`), and full 7-field `policy_commitment_v2` in-circuit enforcement.
