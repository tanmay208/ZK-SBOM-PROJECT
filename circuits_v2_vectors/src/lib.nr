use dep::std;

global SBOM_LEAF_V2_DOMAIN: Field = 0x53424f4d5f4c4541465f5632;
global VULN_LEAF_V2_DOMAIN: Field = 0x56554c4e5f4c4541465f5632;
global VULN_SET_V2_DOMAIN: Field = 0x56554c4e5f5345545f5632;
global POLICY_V2_DOMAIN: Field = 0x504f4c4943595f5632;

pub fn sbom_leaf_v2(comp_hash: Field, eco_bit: Field, is_active: bool) -> Field {
    if !is_active {
        assert(comp_hash == 0);
        assert(eco_bit == 0);
        0
    } else {
        assert(comp_hash != 0);
        assert(eco_bit != 0);
        let inner = std::hash::poseidon::bn254::hash_2([comp_hash, eco_bit]);
        std::hash::poseidon::bn254::hash_2([SBOM_LEAF_V2_DOMAIN, inner])
    }
}

pub fn vuln_leaf_v2(
    comp_hash: Field,
    max_cvss: Field,
    has_unscored: Field,
    eco_bit: Field,
    vuln_set_commit: Field,
    presence: Field,
) -> Field {
    if presence == 0 {
        assert(max_cvss == 0);
        assert(has_unscored == 0);
        assert(vuln_set_commit == 0);
        0
    } else {
        assert(presence == 1);
        assert(comp_hash != 0);
        assert(vuln_set_commit != 0);
        let h0 = std::hash::poseidon::bn254::hash_2([VULN_LEAF_V2_DOMAIN, comp_hash]);
        let h1 = std::hash::poseidon::bn254::hash_2([h0, max_cvss]);
        let h2 = std::hash::poseidon::bn254::hash_2([h1, has_unscored]);
        let h3 = std::hash::poseidon::bn254::hash_2([h2, eco_bit]);
        std::hash::poseidon::bn254::hash_2([h3, vuln_set_commit])
    }
}

pub fn policy_commitment_v2(
    policy_id_field: Field,
    revision: Field,
    max_cvss_int: Field,
    min_coverage_pct: Field,
    allow_unscored: Field,
    ecosystem_mask: Field,
) -> Field {
    let mut h = std::hash::poseidon::bn254::hash_2([POLICY_V2_DOMAIN, policy_id_field]);
    h = std::hash::poseidon::bn254::hash_2([h, revision]);
    h = std::hash::poseidon::bn254::hash_2([h, max_cvss_int]);
    h = std::hash::poseidon::bn254::hash_2([h, min_coverage_pct]);
    h = std::hash::poseidon::bn254::hash_2([h, allow_unscored]);
    std::hash::poseidon::bn254::hash_2([h, ecosystem_mask])
}

#[test]
fn test_sbom_leaf_v2_active_and_padded_match_python() {
    let comp_hash = 0x17dab64a97a3b929871675aeff34b14063d9962a87bbc5c00b519ceedff4589a;
    let active = sbom_leaf_v2(comp_hash, 1, true);
    assert(active == 0x1b47fba3fd4c9c0007ef843860c16167c2410e3efa0fc5b0dd0d87fdfd48c0a4);

    let padded = sbom_leaf_v2(0, 0, false);
    assert(padded == 0);
}

#[test]
fn test_vuln_set_and_leaf_v2_single_and_multi_match_python() {
    let comp_hash = 0x17dab64a97a3b929871675aeff34b14063d9962a87bbc5c00b519ceedff4589a;

    // Single CVE-2021-23337
    let id1 = 0x00da7339b11990755265e8259afc82375c3399213ec144c88fbe58b44ae0c155;
    let set1 = std::hash::poseidon::bn254::hash_2([VULN_SET_V2_DOMAIN, id1]);
    assert(set1 == 0x113e9685664b7727f2a391891cb29bc4d35865835f2490a7349a9353f953cb98);
    let leaf1 = vuln_leaf_v2(comp_hash, 72, 0, 1, set1, 1);
    assert(leaf1 == 0x292a5005e4e42fb84d3f64a9bf8850bccef9fba12e07a66502536dcafbe29b90);

    // Multi sorted: CVE-2020-8203 -> CVE-2021-23337
    let id0 = 0x00f918aeba918cf4afd841bb7805c6a3c30b214dd84577ad5b918b7f9f937aa5;
    let mut set2 = std::hash::poseidon::bn254::hash_2([VULN_SET_V2_DOMAIN, id0]);
    set2 = std::hash::poseidon::bn254::hash_2([set2, id1]);
    assert(set2 == 0x11929ffa1521a1e1da0031d81f6b252356f491a6c24dfea4d83c9a2b0c3f2d89);
    let leaf2 = vuln_leaf_v2(comp_hash, 74, 0, 1, set2, 1);
    assert(leaf2 == 0x25d054d4a21570fbc9f9feb12daef3de5862320058b2fe90b776e62d8449a169);

    // Mixed scored + unscored (pypi eco_bit = 2)
    let unscored_id0 = 0x00a510f6767d37ed360a3bd4b3bd1d05a16ac0e7ad045757a6d80f0b9a1ba460;
    let unscored_id1 = 0x00b8f93c5e273bc69022f22bea435ce21f894cf20aa312a4bd72d0647f822635;
    let mut set_u = std::hash::poseidon::bn254::hash_2([VULN_SET_V2_DOMAIN, unscored_id0]);
    set_u = std::hash::poseidon::bn254::hash_2([set_u, unscored_id1]);
    assert(set_u == 0x1fb93a8a8073c04e317894e52e2c09efbb53a230ea665af42f8f867fcb680ef4);
    let leaf_u = vuln_leaf_v2(comp_hash, 50, 1, 2, set_u, 1);
    assert(leaf_u == 0x2700a4c3c0f3253946833ea7c98af93f77438c4d05b213e0f7bed460aa5d6092);

    // Empty findings
    assert(vuln_leaf_v2(comp_hash, 0, 0, 1, 0, 0) == 0);
}

#[test]
fn test_policy_commitment_v2_matches_python() {
    let pid = 0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;
    let pc = policy_commitment_v2(pid, 2, 70, 100, 0, 3);
    assert(pc == 0x21055d2ba5a5d87fc72307a9a82b7caef35b6753dc6354d49424cb6c6bb23e30);
}

#[test(should_fail)]
fn test_negative_nonzero_padded_sbom_leaf_fails() {
    let _ = sbom_leaf_v2(1, 0, false);
}

#[test(should_fail)]
fn test_negative_nonmember_vuln_with_score_fails() {
    let _ = vuln_leaf_v2(123, 50, 0, 1, 0, 0);
}
