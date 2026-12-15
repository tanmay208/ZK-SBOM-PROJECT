use dep::std;
use crate::smt;

global SBOM_LEAF_V2_DOMAIN: Field = 0x53424f4d5f4c4541465f5632;
global VULN_LEAF_V2_DOMAIN: Field = 0x56554c4e5f4c4541465f5632;
global VULN_SET_V2_DOMAIN: Field = 0x56554c4e5f5345545f5632;
global POLICY_V2_DOMAIN: Field = 0x504f4c4943595f5632;
global CIRCUIT_VERSION_TAG_V2: Field = 0x5a4b53424f4d5f5632;

pub fn is_valid_eco_bit(eco_bit: u32) -> bool {
    (eco_bit == 1) | (eco_bit == 2) | (eco_bit == 4) | (eco_bit == 8) | (eco_bit == 16)
}

pub fn compute_sbom_leaf_v2(comp_hash: Field, eco_bit: u32) -> Field {
    let inner = std::hash::poseidon::bn254::hash_2([comp_hash, eco_bit as Field]);
    std::hash::poseidon::bn254::hash_2([SBOM_LEAF_V2_DOMAIN, inner])
}

pub fn compute_vuln_leaf_v2(
    comp_hash: Field,
    max_cvss: u32,
    has_unscored: u32,
    eco_bit: u32,
    vuln_set_commit: Field,
) -> Field {
    let h0 = std::hash::poseidon::bn254::hash_2([VULN_LEAF_V2_DOMAIN, comp_hash]);
    let h1 = std::hash::poseidon::bn254::hash_2([h0, max_cvss as Field]);
    let h2 = std::hash::poseidon::bn254::hash_2([h1, has_unscored as Field]);
    let h3 = std::hash::poseidon::bn254::hash_2([h2, eco_bit as Field]);
    std::hash::poseidon::bn254::hash_2([h3, vuln_set_commit])
}

pub fn compute_policy_commitment_v2(
    policy_id_field: Field,
    policy_revision: u32,
    policy_max_cvss: u32,
    policy_min_coverage_pct: u32,
    policy_allow_unscored: u32,
    policy_ecosystem_mask: u32,
) -> Field {
    assert(policy_revision >= 1);
    assert(policy_max_cvss <= 100);
    assert(policy_min_coverage_pct <= 100);
    assert((policy_allow_unscored == 0) | (policy_allow_unscored == 1));
    assert((policy_ecosystem_mask >= 1) & (policy_ecosystem_mask <= 31));

    let mut h = std::hash::poseidon::bn254::hash_2([POLICY_V2_DOMAIN, policy_id_field]);
    h = std::hash::poseidon::bn254::hash_2([h, policy_revision as Field]);
    h = std::hash::poseidon::bn254::hash_2([h, policy_max_cvss as Field]);
    h = std::hash::poseidon::bn254::hash_2([h, policy_min_coverage_pct as Field]);
    h = std::hash::poseidon::bn254::hash_2([h, policy_allow_unscored as Field]);
    std::hash::poseidon::bn254::hash_2([h, policy_ecosystem_mask as Field])
}

pub fn verify_sbom_merkle_d<let D: u32>(
    leaf: Field,
    global_idx: u32,
    merkle_path: [Field; D],
    global_sbom_root: Field,
) {
    let mut current_hash = leaf;
    let index_bits = (global_idx as Field).to_le_bits(D);
    for j in 0..D {
        let is_right = index_bits[j];
        let mut left = merkle_path[j];
        let mut right = current_hash;
        if is_right == 0 {
            left = current_hash;
            right = merkle_path[j];
        }
        current_hash = std::hash::poseidon::bn254::hash_2([left, right]);
    }
    assert(current_hash == global_sbom_root);
}

pub fn verify_init_chunk_v2<let D: u32>(
    global_sbom_root: Field,
    policy_commitment_v2: Field,
    chunk_index: u32,
    active_component_count: u32,
    depth_class: u32,
    circuit_version_tag: Field,
    components_commit: Field,
    hash_out_commit: Field,
    components: [Field; 32],
    scores: [u32; 32],
    presence: [u32; 32],
    unscored_flags: [u32; 32],
    eco_bits: [u32; 32],
    vuln_set_commits: [Field; 32],
    path_segments: [[Field; 32]; 32],
    merkle_paths: [[Field; D]; 32],
    policy_id_field: Field,
    policy_revision: u32,
    policy_max_cvss: u32,
    policy_min_coverage_pct: u32,
    policy_allow_unscored: u32,
    policy_ecosystem_mask: u32,
) {
    assert(depth_class == D);
    assert(circuit_version_tag == CIRCUIT_VERSION_TAG_V2);

    let max_leaves: u32 = 1 << (D as u8);
    let total_chunks: u32 = 1 << ((D - 5) as u8);
    assert(chunk_index < total_chunks);
    assert((active_component_count >= 1) & (active_component_count <= max_leaves));

    let computed_policy = compute_policy_commitment_v2(
        policy_id_field,
        policy_revision,
        policy_max_cvss,
        policy_min_coverage_pct,
        policy_allow_unscored,
        policy_ecosystem_mask,
    );
    assert(computed_policy == policy_commitment_v2);

    let mut hash_out_array: [Field; 32] = [0; 32];

    for i in 0..32 {
        let global_idx = chunk_index * 32 + (i as u32);
        let mut vuln_leaf: Field = 0;

        if global_idx < active_component_count {
            assert(components[i] != 0);
            assert(is_valid_eco_bit(eco_bits[i]));
            assert((eco_bits[i] & policy_ecosystem_mask) == eco_bits[i]);
            assert((presence[i] == 0) | (presence[i] == 1));
            assert((unscored_flags[i] == 0) | (unscored_flags[i] == 1));
            assert(scores[i] <= 100);
            assert(scores[i] <= policy_max_cvss);
            assert((unscored_flags[i] == 0) | (policy_allow_unscored == 1));

            let sbom_leaf = compute_sbom_leaf_v2(components[i], eco_bits[i]);
            verify_sbom_merkle_d(sbom_leaf, global_idx, merkle_paths[i], global_sbom_root);

            if presence[i] == 0 {
                assert(scores[i] == 0);
                assert(unscored_flags[i] == 0);
                assert(vuln_set_commits[i] == 0);
                vuln_leaf = 0;
            } else {
                assert(vuln_set_commits[i] != 0);
                vuln_leaf = compute_vuln_leaf_v2(
                    components[i],
                    scores[i],
                    unscored_flags[i],
                    eco_bits[i],
                    vuln_set_commits[i],
                );
            }
        } else {
            assert(components[i] == 0);
            assert(eco_bits[i] == 0);
            assert(scores[i] == 0);
            assert(presence[i] == 0);
            assert(unscored_flags[i] == 0);
            assert(vuln_set_commits[i] == 0);
            verify_sbom_merkle_d(0, global_idx, merkle_paths[i], global_sbom_root);
            vuln_leaf = 0;
        }

        hash_out_array[i] = smt::verify_smt_segment(components[i], 0, vuln_leaf, path_segments[i]);
    }

    assert(smt::hash_32(components) == components_commit);
    assert(smt::hash_32(hash_out_array) == hash_out_commit);
}
