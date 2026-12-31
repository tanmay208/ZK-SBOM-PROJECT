# Cryptography and Circuits

## Cryptographic Stack & Frozen Invariants
- **Toolchain:** Noir `0.32.0` (`/opt/nargo/bin/nargo`) and Barretenberg `0.46.1` (`/opt/bb/bb`).
- **Hash & Trees:** Poseidon BN254 (`t=3` / `t=5` sponge for component leaf hashing, `MAX_COMPONENT_FIELDS = 216` → `6,695` B max canonical component JSON) and 256-level Sparse Merkle Tree (`SparseMerkleTree(depth=256)`).
- **Proof Size Formula:** `(32 * num_public_inputs) + 2144` bytes (UltraPlonk).
  - **V1 (`1.0`, frozen):** `5 / 4 / 3` public inputs → `2,304` / `2,272` / `2,240` bytes.
  - **V2 (`2.0`, dynamic-depth):** `8 / 5 / 4` public inputs → `2,400` / `2,304` / `2,272` bytes.
- **V1 Frozen Assets:** `MASTER_SEGMENT_32/`, `circuits_dev/`, `circuits_v2_vectors/`, `backend/shared/crypto/profile.json`, V1 VKs, V1 proof `.zip` archives (`archive/proofs/`), and historical certificates.
- **V2 Frozen Assets:** `V2_CIRCUITS/` (`6` packages: `segment_init_v2_d{5,7,10,12}`, `segment_mid_v2`, `segment_final_v2`), compiled ACIR JSONs, VKs, and `V2_CIRCUITS/v2_manifest.json` (`manifest_digest: 14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9`, file SHA-256 `39d6d871d5126610638e9c58f04852b5905eeb45f76fba1d48c3f09556fab8f3`).
- **Strict Dispatch:** `backend/shared/crypto/version_dispatch.py` requires explicit `protocol_version` (`"1.0"` or `"2.0"`). Never introduce implicit fallback between V1 and V2, cross-version proof/VK mixing, SP1, or RISC Zero.

## Proof Capacity & Intake Reachability Matrix
| Protocol / Depth | Max Comps | Chunks (`32`/chunk) | Segments (`8`/chunk) | HTTP Intake Reachable? | Demonstrated E2E Status |
|---|---:|---:|---:|---|---|
| V1 (`1.0`, fixed `d10`) | `1,024` | `32` | `256` | YES (`<= 1,024`) | **PASS (`837` real comps, `1.88 MiB`)** |
| V2 `d5` | `32` | `1` | `8` | YES | **PASS (`8/8` segs, `2` active comps)** |
| V2 `d7` | `128` | `4` | `32` | YES | **PASS (`32/32` segs, `2` active comps padded)** |
| V2 `d10` | `1,024` | `32` | `256` | YES (`<= 1,024`) | **`BLOCKED`** *(RAM/time)* |
| V2 `d12` | `4,096` | `128` | `1,024` | **NO** *(capped at `1,024` by `shared/crypto/merkle.py`)* | **`NOT TESTED`** |

## Proof Generation & Verification Lifecycle
1. **Witness & Proving:** `zkp-worker` builds authentic 256-level SMT sibling paths (including mandatory non-membership proofs for padded `key=0` lanes in V2), executes `nargo execute` and `bb prove` in scratch space inside the non-root container using read-only `/V2_CIRCUITS` and `/opt/bb-crs/{init,segment}`, and verifies each proof immediately with `bb verify` (`verified: 1`).
2. **Persistence:** Completed proofs are atomically promoted to `/archive/v2/<job_id>/` (gitignored) with `manifest.json` and recorded in `zkp.v2_job_commitments`, `zkp.chunk_proof_sets`, and `zkp.segment_proofs`.
3. **Independent Verification:** `verification-service` validates manifest digest, VK SHA-256, public commitment binding ($R_{\text{SBOM}}$, $R_{\text{VulnDB}}$, $H_{\text{Policy}}$), 7-field V2 policy commitment recomputation, chunk completeness/hash chaining, and `bb verify` before issuing a certificate. Never equate witness generation, mocks, or proof sizes with cryptographic verification.
