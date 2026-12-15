# Cryptographic Validation Methodology

## Evidence layers

1. **Source/profile inspection:** circuit sources, compiler metadata, artifact hashes, profile limits, and backend verifier topology.
2. **Known-answer/vector checks:** Python and Noir-compatible vectors retained in the repository, including backend/shared/tests/vectors/crypto_vectors.json and Stage21 reference-vector evidence.
3. **Proof-system execution:** Nargo witness/proof generation and Barretenberg verification, when a specific execution is documented with runtime evidence.
4. **Application/archive verification:** archive schema/topology checks, public-input binding, and persisted segment-proof correspondence.
5. **Application lifecycle tests:** persistence, authorization, idempotency, verification state, and certificate/revocation tests.

These layers answer different questions. Unit tests and archive hashes alone do not show that a new proof was generated or cryptographically verified.

## V1 & V2 Workload Validation Status

- **V1 Large-Workload Evidence (`MASTER_SEGMENT_32/`):** Revalidated 1,024-component depth-10 workload (`32` chunks × `8` SMT segments = `256` proofs/job) with completed proof ZIP archives preserved in `archive/proofs/`.
- **V2 Staged Evidence (`V2_CIRCUITS/`):** Stage 5C-1 compiled `6/6` packages via `nargo 0.32.0`, passed `24/24` V2 circuit-package Noir tests + `5/5` `circuits_v2_vectors` tests + `29/29` combined Python tests, and solved a `d5` witness. Empirical `bb prove`/`bb verify` and Stage 5C-2 remain pending explicit user authorization (see [PHASE_5_V2_IMPLEMENTATION_STATUS.md](../../MASTER_PROJECT_CONTEXT/PHASE_5_V2_IMPLEMENTATION_STATUS.md) and [TESTING_AND_VALIDATION_GUIDE.md](../../MASTER_PROJECT_CONTEXT/TESTING_AND_VALIDATION_GUIDE.md)).

## Reproduction caveats

Proof execution requires the matching toolchain, profile-selected artifacts, resources, and configured database. The historical Stage21L report says peak memory, archive size, and disk usage were not captured. No new benchmark or general performance claim is made.
