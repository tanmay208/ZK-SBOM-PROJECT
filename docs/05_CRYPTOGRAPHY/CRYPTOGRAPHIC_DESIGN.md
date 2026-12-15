# Cryptographic Design

## Design intent

The system represents SBOM and vulnerability information using commitments and checks a policy statement with Noir circuits. The application associates verification with an SBOM root, vulnerability database root, and policy hash. A proof is meaningful only for the statement, public inputs, circuit artifacts, and verification key to which it is bound.

## Data and hash path

The backend includes component canonicalization and identity resolution, field encoding, Poseidon BN254 hashing, Merkle-root construction, and sparse Merkle tree code under `sbom_service` and `backend/shared/crypto`. Frozen V1 Noir sources live in [MASTER_SEGMENT_32/](../../MASTER_SEGMENT_32/) (with `circuits_dev/`), while Stage 5C-1 V2 dynamic-depth sources live in [V2_CIRCUITS/](../../V2_CIRCUITS/). Exact encoding and public-input contracts are maintained in [CRYPTOGRAPHIC_ARCHITECTURE.md](../../MASTER_PROJECT_CONTEXT/CRYPTOGRAPHIC_ARCHITECTURE.md) and [CRYPTOGRAPHY_RULES.md](../../MASTER_PROJECT_CONTEXT/project_context/CRYPTOGRAPHY_RULES.md).

## Decomposed SMT profile

The checked-in crypto profile declares a production maximum of 1,024 components, Merkle depth 10, and SMT depth 256. Stage17–19 design and the Stage21L report describe 32-component chunks and eight 32-level SMT segments per chunk. The profile selects and hash-checks configured circuit and verification-key artifacts. These parameters describe checked-in configuration and historical evidence; they do not imply this consolidation reran proof generation.

## Public and private data

The intended witness includes SBOM-side information needed by the circuit. Public commitments bind verification to identified roots and policy state, while public inputs and returned certificate/status metadata remain observable. For exact signal lists and V1/V2 public-input ordering, consult [CRYPTOGRAPHIC_ARCHITECTURE.md](../../MASTER_PROJECT_CONTEXT/CRYPTOGRAPHIC_ARCHITECTURE.md), [CRYPTOGRAPHY_RULES.md](../../MASTER_PROJECT_CONTEXT/project_context/CRYPTOGRAPHY_RULES.md), and the Noir circuit sources under `MASTER_SEGMENT_32/` and `V2_CIRCUITS/`.

## Claim boundary

A successful proof supports the exact encoded predicate over supplied committed inputs. It does not attest vulnerability snapshot completeness or freshness, correctness of the original SBOM, absence of all vulnerabilities, or software runtime behavior. Hashes provide binding/integrity only according to their construction; archive SHA-256 is not a substitute for semantic proof verification.
