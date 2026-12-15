# Cryptographic Architecture — V1 (Frozen) & V2 (Staged Development)

## 1. Frozen V1 Architecture (`MASTER_SEGMENT_32/`) — DO NOT MODIFY
- **Primitives:** BN254 Poseidon (`shared/crypto/poseidon_bn254.py`), component Poseidon sponge (`component_hash.py`), 256-level vulnerability SMT (`smt.py`, `EMPTY_HASHES[0] = 0`).
- **Topology:** Fixed depth `10` SBOM Merkle tree (`1,024` padded leaves = `32` chunks × `8` SMT segments = **`256` proofs/job**).
  - `segment_init_32` (`2,304` bytes serialized: `160` public + `2,144` proof): `global_sbom_root`, `policy_hash_v1 = Poseidon_1([max_cvss])`, `chunk_index`, `components_commit`, `hash_out_commit`.
  - `segment_mid_32` (`2,272` bytes: `128 + 2,144`): `segment_index ∈ 1..6`, `components_commit`, `hash_in_commit`, `hash_out_commit`.
  - `segment_final_32` (`2,240` bytes: `96 + 2,144`): `vulnerability_db_root`, `components_commit`, `hash_in_commit`.
- *Doc Discrepancy Resolved:* Serialized `.proof` files include `32 * num_public_inputs` prepended bytes (`2,304`/`2,272`/`2,240` bytes), not raw `2,144` bytes.
- **V1 Preservation Rule:** `MASTER_SEGMENT_32/`, `circuits_dev/`, `backend/shared/crypto/profile.json`, V1 verification keys, V1 proof formats, V1 archives, and historical certificates are **FROZEN** and must never be modified or silently routed into V2 logic.

## 2. V2 Architecture (`V2_CIRCUITS/`, MP48/49/49A/50/51/52) — Stage 5C-1 (`CONDITIONAL PASS`)
- **Versioned Depth-Class Decomposed Families (`V2-DC`):** Compile-time depth classes `d ∈ {5, 7, 10, 12}` (`32`, `128`, `1,024`, `4,096` components; `8`, `32`, `256`, `1,024` segment proofs) sharing `segment_mid_v2` and `segment_final_v2`.
- **Authenticated Leaves (`shared/crypto/v2_commitments.py` + `V2_CIRCUITS/shared_v2/src/v2_leaf.nr`):**
  - `sbom_leaf_v2`: Active `Poseidon_2([SBOM_LEAF_V2_DOMAIN, Poseidon_2([comp_hash, eco_bit])])`; Padded `0` (`comp_hash=0, eco_bit=0`). Repeated component instances at distinct global indices remain permitted (`identity.py`).
  - `vuln_leaf_v2`: Canonical freeze-time aggregate per component (`VULN_LEAF_V2_DOMAIN -> comp_hash -> max_cvss -> has_unscored -> eco_bit -> vuln_set_commit`).
  - `policy_commitment_v2`: 7-field `POLICY_V2_DOMAIN` chain (`policy_id_field, revision, max_cvss_int, min_coverage_pct, allow_unscored, ecosystem_mask`). Coverage threshold enforcement remains a trusted verification-service precondition over frozen snapshots.
- **Compiled Stage 5C-1 Deliverables (`V2_CIRCUITS/*/target/*.json`):**
  - All 6 compiled ACIR artifacts (`segment_init_v2_d{5,7,10,12}`, `segment_mid_v2`, `segment_final_v2`) exist on disk as active Stage 5C-1 deliverables for Stage 5C-2 and **must NOT be deleted, moved, unnecessarily regenerated, or replaced without hash verification**.
  - Protected helper crates: `V2_CIRCUITS/shared_v2/` and `circuits_v2_vectors/` must likewise remain untouched during cleanup or documentation tasks.
- **Public-Input ABI Contracts & Empirical Proof-Size Verification Gap:**
  - Compiled ABI public-input counts are verified as **`8/8/8/8/5/4`** (`segment_init_v2_d{5,7,10,12}`: `8`; `segment_mid_v2`: `5`; `segment_final_v2`: `4`).
  - Expected V2 serialized proof sizes (**Init: `2,400` bytes**, **Mid: `2,304` bytes**, **Final: `2,272` bytes**) remain **design expectations, NOT empirically verified results**: a `nargo execute witness` check solved on `d5`, whereas `bb prove` / `bb verify` (`0.46.1`) exceeded the 5-minute 2-CPU container window and remains pending Stage 5C-2.
  - **No unapproved proving systems:** Do NOT introduce SP1, RISC Zero, or another proving system during Phase 5.
