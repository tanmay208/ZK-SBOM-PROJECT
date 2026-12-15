use dep::shared_v2::{smt, v2_leaf};

fn main(
    vulnerability_db_root: pub Field,
    circuit_version_tag: pub Field,
    components_commit: pub Field,
    hash_in_commit: pub Field,
    components: [Field; 32],
    hash_in_array: [Field; 32],
    path_segments: [[Field; 32]; 32],
) {
    assert(circuit_version_tag == v2_leaf::CIRCUIT_VERSION_TAG_V2);
    assert(smt::hash_32(components) == components_commit);
    assert(smt::hash_32(hash_in_array) == hash_in_commit);

    for i in 0..32 {
        let hash_out = smt::verify_smt_segment(components[i], 224, hash_in_array[i], path_segments[i]);
        assert(hash_out == vulnerability_db_root);
    }
}

#[test]
fn test_valid_final_segment() {
    let comps: [Field; 32] = [0; 32];
    let hash_in: [Field; 32] = [0; 32];
    let paths: [[Field; 32]; 32] = [[0; 32]; 32];
    let root = smt::verify_smt_segment(comps[0], 224, hash_in[0], paths[0]);
    main(root, v2_leaf::CIRCUIT_VERSION_TAG_V2, smt::hash_32(comps), smt::hash_32(hash_in), comps, hash_in, paths);
}

#[test(should_fail)]
fn test_neg_final_wrong_vuln_db_root() {
    let comps: [Field; 32] = [0; 32];
    let hash_in: [Field; 32] = [0; 32];
    let paths: [[Field; 32]; 32] = [[0; 32]; 32];
    let root = smt::verify_smt_segment(comps[0], 224, hash_in[0], paths[0]);
    main(root + 1, v2_leaf::CIRCUIT_VERSION_TAG_V2, smt::hash_32(comps), smt::hash_32(hash_in), comps, hash_in, paths);
}

#[test(should_fail)]
fn test_neg_final_wrong_version_tag() {
    let comps: [Field; 32] = [0; 32];
    let hash_in: [Field; 32] = [0; 32];
    let paths: [[Field; 32]; 32] = [[0; 32]; 32];
    let root = smt::verify_smt_segment(comps[0], 224, hash_in[0], paths[0]);
    main(root, 0x999, smt::hash_32(comps), smt::hash_32(hash_in), comps, hash_in, paths);
}
