---
trigger: model_decision
description: Apply when touching circuits, proofs, VKs, profiles, manifests, proof parsing, public inputs, cryptographic runtime, or verification tests.
---

# Cryptographic Invariants & Verification Standards

**Authoritative Specifications:** [CRYPTOGRAPHIC_ARCHITECTURE.md](../../CRYPTOGRAPHIC_ARCHITECTURE.md), [PHASE_5_V2_IMPLEMENTATION_STATUS.md](../../PHASE_5_V2_IMPLEMENTATION_STATUS.md), and [CRYPTOGRAPHY_RULES.md](../../project_context/CRYPTOGRAPHY_RULES.md)

1. **Roadmap & V1/V2 Boundaries**: Map cryptographic work to [CURRENT_ROADMAP.md](../../CURRENT_ROADMAP.md). V1 (`MASTER_SEGMENT_32/`, `circuits_dev/`, V1 VKs, V1 proof formats `2,304`/`2,272`/`2,240` B, V1 archives) is **FROZEN**. Preserve V2 Stage 5C-1 compiled ACIR deliverables (`V2_CIRCUITS/*/target/*.json`) and `circuits_v2_vectors/` until authorized Stage 5C-2 work. Do not introduce SP1 or RISC Zero.
2. **Pinned Toolchain**: Noir `0.32.0` (`noirc 0.32.0`), Barretenberg `0.46.1` (`@noir-lang/backend_barretenberg@0.32.0` / `@aztec/bb.js@0.46.1`). Do not modify circuits or crypto versions without authorization.
3. **BN254 & Poseidon**: Preserve canonical 32-byte big-endian BN254 scalar field encoding ($x < r$). Poseidon sponge permutation is pinned to $t=3$ for binary Merkle nodes and $t=2$ for leaf commitments.
4. **Tree Topologies**: V1 uses Depth 10 binary SBOM Merkle tree (`1,024` padded leaves) and Depth 256 vulnerability SMT (`AUD-A-010` dynamic depth precomputation). V2 introduces depth classes `d ∈ {5, 7, 10, 12}` (`32..4,096` leaves) with authenticated `sbom_leaf_v2`, `vuln_leaf_v2`, and 7-field `policy_commitment_v2`.
5. **Legacy ACIR Body**: The UltraPlonk proof body is strictly `2,144` bytes for Noir `0.32.0` + `32 * num_public_inputs` bytes serialized.
6. **Fail-Closed Verification**: Only an explicit Boolean `true` from the official Barretenberg verifier constitutes cryptographic acceptance. CLI exit codes alone are not authority.
7. **Distinct Error Categories**: `STRUCTURAL_REJECTION`, `RUNTIME_FAILURE`, and `ENVIRONMENT_FAILURE` must remain strictly distinct from `CRYPTOGRAPHIC_FALSE`.
8. **Anti-Mocking & Empirical Honesty**: Never equate mocks, witness generation (`nargo execute witness`), skipped tests, or unverified expected V2 proof sizes (`2,400`/`2,304`/`2,272` B) with live proof verification.
