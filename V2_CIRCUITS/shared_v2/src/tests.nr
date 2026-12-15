use dep::std;
use crate::{smt, v2_leaf};

fn empty_hashes_32() -> [Field; 33] {
    let mut eh: [Field; 33] = [0; 33];
    for d in 0..32 {
        eh[d + 1] = std::hash::poseidon::bn254::hash_2([eh[d], eh[d]]);
    }
    eh
}

fn compute_sbom_root_and_paths_d<let D: u32>(
    leaves: [Field; 32],
    chunk_index: u32,
) -> (Field, [[Field; D]; 32]) {
    let mut eh: [Field; 13] = [0; 13];
    for d in 0..12 {
        eh[d + 1] = std::hash::poseidon::bn254::hash_2([eh[d], eh[d]]);
    }

    // Build chunk-local 5-level subtree for the 32 leaves, then lift up D-5 levels with empty siblings
    let mut level0 = leaves;
    let mut level1: [Field; 16] = [0; 16];
    let mut level2: [Field; 8] = [0; 8];
    let mut level3: [Field; 4] = [0; 4];
    let mut level4: [Field; 2] = [0; 2];

    for i in 0..16 {
        level1[i] = std::hash::poseidon::bn254::hash_2([level0[2 * i], level0[2 * i + 1]]);
    }
    for i in 0..8 {
        level2[i] = std::hash::poseidon::bn254::hash_2([level1[2 * i], level1[2 * i + 1]]);
    }
    for i in 0..4 {
        level3[i] = std::hash::poseidon::bn254::hash_2([level2[2 * i], level2[2 * i + 1]]);
    }
    for i in 0..2 {
        level4[i] = std::hash::poseidon::bn254::hash_2([level3[2 * i], level3[2 * i + 1]]);
    }
    let chunk_root = std::hash::poseidon::bn254::hash_2([level4[0], level4[1]]);

    let mut paths: [[Field; D]; 32] = [[0; D]; 32];
    for i in 0..32 {
        paths[i][0] = level0[i ^ 1];
        paths[i][1] = level1[(i >> 1) ^ 1];
        paths[i][2] = level2[(i >> 2) ^ 1];
        paths[i][3] = level3[(i >> 3) ^ 1];
        paths[i][4] = level4[(i >> 4) ^ 1];
        for j in 5..D {
            paths[i][j] = eh[j];
        }
    }

    let mut root = chunk_root;
    let chunk_bits = (chunk_index as Field).to_le_bits(D - 5);
    for j in 5..D {
        if chunk_bits[j - 5] == 0 {
            root = std::hash::poseidon::bn254::hash_2([root, eh[j]]);
        } else {
            root = std::hash::poseidon::bn254::hash_2([eh[j], root]);
        }
    }

    (root, paths)
}

fn make_fixture<let D: u32>(active_count: u32, chunk_index: u32, repeated_comp: bool) -> (
    Field, Field, u32, u32, u32, Field, Field, Field,
    [Field; 32], [u32; 32], [u32; 32], [u32; 32], [u32; 32], [Field; 32],
    [[Field; 32]; 32], [[Field; D]; 32],
    Field, u32, u32, u32, u32, u32,
) {
    let comp0: Field = 0x17dab64a97a3b929871675aeff34b14063d9962a87bbc5c00b519ceedff4589a;
    let comp1: Field = if repeated_comp { comp0 } else { 0x123456789abcdef };
    let set0: Field = 0x113e9685664b7727f2a391891cb29bc4d35865835f2490a7349a9353f953cb98;

    let mut components: [Field; 32] = [0; 32];
    let mut scores: [u32; 32] = [0; 32];
    let mut presence: [u32; 32] = [0; 32];
    let mut unscored_flags: [u32; 32] = [0; 32];
    let mut eco_bits: [u32; 32] = [0; 32];
    let mut vuln_set_commits: [Field; 32] = [0; 32];
    let mut sbom_leaves: [Field; 32] = [0; 32];
    let mut vuln_leaves: [Field; 32] = [0; 32];

    for i in 0..32 {
        let g = chunk_index * 32 + (i as u32);
        if g < active_count {
            let c = if i == 0 { comp0 } else { comp1 };
            components[i] = c;
            eco_bits[i] = 1; // npm
            if i == 0 {
                presence[i] = 1;
                scores[i] = 65;
                vuln_set_commits[i] = set0;
                vuln_leaves[i] = v2_leaf::compute_vuln_leaf_v2(c, 65, 0, 1, set0);
            }
            sbom_leaves[i] = v2_leaf::compute_sbom_leaf_v2(c, 1);
        }
    }

    let (sbom_root, merkle_paths) = compute_sbom_root_and_paths_d::<D>(sbom_leaves, chunk_index);
    let eh = empty_hashes_32();
    let mut path_segments: [[Field; 32]; 32] = [[0; 32]; 32];
    let mut hash_out_array: [Field; 32] = [0; 32];
    for i in 0..32 {
        for j in 0..32 {
            path_segments[i][j] = eh[j];
        }
        hash_out_array[i] = smt::verify_smt_segment(components[i], 0, vuln_leaves[i], path_segments[i]);
    }

    let pid: Field = 0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;
    let p_commit = v2_leaf::compute_policy_commitment_v2(pid, 2, 70, 100, 0, 3);
    let comp_commit = smt::hash_32(components);
    let out_commit = smt::hash_32(hash_out_array);

    (
        sbom_root, p_commit, chunk_index, active_count, D, v2_leaf::CIRCUIT_VERSION_TAG_V2,
        comp_commit, out_commit, components, scores, presence, unscored_flags, eco_bits,
        vuln_set_commits, path_segments, merkle_paths, pid, 2, 70, 100, 0, 3,
    )
}

#[test]
fn test_valid_d5_d7_d10_d12_and_repeated_components() {
    let f5 = make_fixture::<5>(2, 0, true); // repeated legitimate components at idx 0 & 1
    v2_leaf::verify_init_chunk_v2(f5.0, f5.1, f5.2, f5.3, f5.4, f5.5, f5.6, f5.7, f5.8, f5.9, f5.10, f5.11, f5.12, f5.13, f5.14, f5.15, f5.16, f5.17, f5.18, f5.19, f5.20, f5.21);

    let f7 = make_fixture::<7>(35, 1, false);
    v2_leaf::verify_init_chunk_v2(f7.0, f7.1, f7.2, f7.3, f7.4, f7.5, f7.6, f7.7, f7.8, f7.9, f7.10, f7.11, f7.12, f7.13, f7.14, f7.15, f7.16, f7.17, f7.18, f7.19, f7.20, f7.21);

    let f10 = make_fixture::<10>(2, 0, false);
    v2_leaf::verify_init_chunk_v2(f10.0, f10.1, f10.2, f10.3, f10.4, f10.5, f10.6, f10.7, f10.8, f10.9, f10.10, f10.11, f10.12, f10.13, f10.14, f10.15, f10.16, f10.17, f10.18, f10.19, f10.20, f10.21);

    let f12 = make_fixture::<12>(2, 0, false);
    v2_leaf::verify_init_chunk_v2(f12.0, f12.1, f12.2, f12.3, f12.4, f12.5, f12.6, f12.7, f12.8, f12.9, f12.10, f12.11, f12.12, f12.13, f12.14, f12.15, f12.16, f12.17, f12.18, f12.19, f12.20, f12.21);
}

#[test(should_fail)]
fn test_neg_wrong_sbom_root() {
    let f = make_fixture::<5>(2, 0, false);
    v2_leaf::verify_init_chunk_v2(f.0 + 1, f.1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_wrong_policy_commitment() {
    let f = make_fixture::<5>(2, 0, false);
    v2_leaf::verify_init_chunk_v2(f.0, f.1 + 1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_wrong_depth_class() {
    let f = make_fixture::<5>(2, 0, false);
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, 7, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_wrong_version_tag() {
    let f = make_fixture::<5>(2, 0, false);
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, f.4, 0x1234, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_invalid_active_count_zero() {
    let f = make_fixture::<5>(2, 0, false);
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, 0, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_out_of_range_chunk_index() {
    let f = make_fixture::<5>(2, 0, false);
    v2_leaf::verify_init_chunk_v2(f.0, f.1, 1, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_nonzero_padded_component() {
    let mut f = make_fixture::<5>(2, 0, false);
    f.8[2] = 999;
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, f.4, f.5, smt::hash_32(f.8), f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_nonzero_padded_eco_bit() {
    let mut f = make_fixture::<5>(2, 0, false);
    f.12[2] = 1;
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_nonzero_padded_score() {
    let mut f = make_fixture::<5>(2, 0, false);
    f.9[2] = 10;
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_nonzero_padded_presence() {
    let mut f = make_fixture::<5>(2, 0, false);
    f.10[2] = 1;
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_nonzero_padded_unscored() {
    let mut f = make_fixture::<5>(2, 0, false);
    f.11[2] = 1;
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_nonzero_padded_vuln_set_commit() {
    let mut f = make_fixture::<5>(2, 0, false);
    f.13[2] = 777;
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_cvss_exceeds_policy() {
    let mut f = make_fixture::<5>(2, 0, false);
    f.9[0] = 75; // > policy_max_cvss 70
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_disallowed_unscored_flag() {
    let mut f = make_fixture::<5>(2, 0, false);
    f.11[0] = 1; // policy_allow_unscored == 0
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_disallowed_ecosystem_bit() {
    let mut f = make_fixture::<5>(2, 0, false);
    f.12[0] = 4; // maven not in mask 3 (npm|pypi)
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}

#[test(should_fail)]
fn test_neg_altered_vuln_set_commit_breaks_hash_out() {
    let mut f = make_fixture::<5>(2, 0, false);
    f.13[0] = f.13[0] + 1;
    v2_leaf::verify_init_chunk_v2(f.0, f.1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10, f.11, f.12, f.13, f.14, f.15, f.16, f.17, f.18, f.19, f.20, f.21);
}
