use dep::shared_v2::{smt, v2_leaf};

fn main(
    segment_index: pub u32,
    circuit_version_tag: pub Field,
    components_commit: pub Field,
    hash_in_commit: pub Field,
    hash_out_commit: pub Field,
    components: [Field; 32],
    hash_in_array: [Field; 32],
    path_segments: [[Field; 32]; 32],
) {
    assert(circuit_version_tag == v2_leaf::CIRCUIT_VERSION_TAG_V2);
    assert((segment_index >= 1) & (segment_index <= 6));
    assert(smt::hash_32(components) == components_commit);
    assert(smt::hash_32(hash_in_array) == hash_in_commit);

    let start_level = segment_index * 32;
    let mut hash_out_array: [Field; 32] = [0; 32];

    for i in 0..32 {
        hash_out_array[i] = smt::verify_smt_segment(components[i], start_level, hash_in_array[i], path_segments[i]);
    }

    assert(smt::hash_32(hash_out_array) == hash_out_commit);
}

#[test]
fn test_valid_mid_segments_1_and_6() {
    let comps: [Field; 32] = [0; 32];
    let hash_in: [Field; 32] = [0; 32];
    let paths: [[Field; 32]; 32] = [[0; 32]; 32];
    let c_commit = smt::hash_32(comps);
    let in_commit = smt::hash_32(hash_in);
    let mut out1: [Field; 32] = [0; 32];
    for i in 0..32 {
        out1[i] = smt::verify_smt_segment(comps[i], 32, hash_in[i], paths[i]);
    }
    main(1, v2_leaf::CIRCUIT_VERSION_TAG_V2, c_commit, in_commit, smt::hash_32(out1), comps, hash_in, paths);
}

#[test(should_fail)]
fn test_neg_invalid_mid_segment_index_0() {
    let comps: [Field; 32] = [0; 32];
    let hash_in: [Field; 32] = [0; 32];
    let paths: [[Field; 32]; 32] = [[0; 32]; 32];
    main(0, v2_leaf::CIRCUIT_VERSION_TAG_V2, smt::hash_32(comps), smt::hash_32(hash_in), 0, comps, hash_in, paths);
}

#[test(should_fail)]
fn test_neg_invalid_mid_segment_index_7() {
    let comps: [Field; 32] = [0; 32];
    let hash_in: [Field; 32] = [0; 32];
    let paths: [[Field; 32]; 32] = [[0; 32]; 32];
    main(7, v2_leaf::CIRCUIT_VERSION_TAG_V2, smt::hash_32(comps), smt::hash_32(hash_in), 0, comps, hash_in, paths);
}

#[test(should_fail)]
fn test_neg_mid_broken_hash_linkage() {
    let comps: [Field; 32] = [0; 32];
    let hash_in: [Field; 32] = [0; 32];
    let paths: [[Field; 32]; 32] = [[0; 32]; 32];
    main(1, v2_leaf::CIRCUIT_VERSION_TAG_V2, smt::hash_32(comps), smt::hash_32(hash_in) + 1, 0, comps, hash_in, paths);
}
