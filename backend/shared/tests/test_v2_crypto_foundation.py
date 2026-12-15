"""
Milestone 5B: V2 Cryptographic Helpers, Reference Vectors, Manifest Versioning,
and Adversarial Soundness Tests.
"""
from __future__ import annotations

import copy
import pytest

from shared.crypto.poseidon_bn254 import BN254_PRIME
from shared.crypto.v2_commitments import (
    aggregate_component_vulnerabilities_v2,
    compute_policy_commitment_v2,
    compute_sbom_leaf_v2,
    compute_vuln_leaf_v2,
    compute_vuln_set_commitment_v2,
    ecosystem_to_bit,
)
from shared.crypto.v2_manifest import (
    build_v2_artifact_manifest,
    canonical_manifest_json,
    compute_manifest_digest,
    validate_v2_artifact_manifest,
)
from shared.crypto.v2_vectors import build_reference_vectors


def test_reference_vectors_reproducible():
    v1 = build_reference_vectors()
    v2 = build_reference_vectors()
    assert v1 == v2
    assert v1["sbom_leaf_active_npm"]["value"] == "0x1b47fba3fd4c9c0007ef843860c16167c2410e3efa0fc5b0dd0d87fdfd48c0a4"
    assert v1["sbom_leaf_padded"]["value"] == "0x0000000000000000000000000000000000000000000000000000000000000000"
    assert v1["vuln_agg_multi"]["max_cvss"] == 74
    assert v1["vuln_agg_mixed_unscored"]["has_unscored"] == 1
    assert v1["policy_commitment_v2"]["value"] == "0x21055d2ba5a5d87fc72307a9a82b7caef35b6753dc6354d49424cb6c6bb23e30"


def test_sbom_leaf_active_padding_and_adversarial_inputs():
    comp = 0x17DAB64A97A3B929871675AEFF34B14063D9962A87BBC5C00B519CEEDFF4589A
    assert compute_sbom_leaf_v2(0, 0, is_active=False) == 0
    assert compute_sbom_leaf_v2(comp, 1, is_active=True) != compute_sbom_leaf_v2(comp, 2, is_active=True)

    # Treating padding as active or active as non-zero padding fails closed
    with pytest.raises(ValueError):
        compute_sbom_leaf_v2(0, 1, is_active=True)
    with pytest.raises(ValueError):
        compute_sbom_leaf_v2(comp, 0, is_active=False)
    with pytest.raises(ValueError):
        compute_sbom_leaf_v2(BN254_PRIME, 1, is_active=True)


def test_vulnerability_aggregation_completeness_and_adversarial_cases():
    comp = 0x17DAB64A97A3B929871675AEFF34B14063D9962A87BBC5C00B519CEEDFF4589A
    r1 = {"advisory_id": "CVE-2021-23337", "source_name": "NVD", "cvss_base_score": 7.2, "severity": "HIGH"}
    r2 = {"advisory_id": "CVE-2020-8203", "source_name": "OSV", "cvss_base_score": 7.4, "severity": "HIGH"}
    r_unscored = {"advisory_id": "GHSA-u1", "source_name": "GITHUB", "cvss_base_score": None, "severity": "UNKNOWN"}

    # Reordering and duplicating yield identical aggregate & leaf
    a_fwd = aggregate_component_vulnerabilities_v2(comp, 1, [r1, r2])
    a_rev = aggregate_component_vulnerabilities_v2(comp, 1, [r2, r1, r1])
    assert a_fwd == a_rev
    assert a_fwd.advisory_count == 2
    assert a_fwd.max_cvss == 74

    # Omitting a vulnerability record changes both vuln_set_commit and vuln_leaf
    a_omit = aggregate_component_vulnerabilities_v2(comp, 1, [r1])
    assert a_omit.vuln_set_commit != a_fwd.vuln_set_commit
    assert a_omit.vuln_leaf != a_fwd.vuln_leaf

    # Mixed scored + unscored preserves has_unscored=1
    a_mix = aggregate_component_vulnerabilities_v2(comp, 1, [r1, r_unscored])
    assert a_mix.has_unscored == 1
    assert a_mix.max_cvss == 72

    # Changing ecosystem changes vuln_leaf
    a_pypi = aggregate_component_vulnerabilities_v2(comp, ecosystem_to_bit("pypi"), [r1, r2])
    assert a_pypi.vuln_leaf != a_fwd.vuln_leaf

    # Non-member leaf rejects non-zero fields
    with pytest.raises(ValueError):
        compute_vuln_leaf_v2(comp, 10, 0, 1, 0, presence=0)


def test_policy_commitment_sensitivity_and_bounds():
    pid = 0x123456
    base = compute_policy_commitment_v2(pid, revision=1, max_cvss_int=70, min_coverage_pct=100, allow_unscored=False, ecosystem_mask=3)

    # Changing any single policy field changes commitment
    assert compute_policy_commitment_v2(pid + 1, 1, 70, 100, False, 3) != base
    assert compute_policy_commitment_v2(pid, 2, 70, 100, False, 3) != base
    assert compute_policy_commitment_v2(pid, 1, 71, 100, False, 3) != base
    assert compute_policy_commitment_v2(pid, 1, 70, 95, False, 3) != base
    assert compute_policy_commitment_v2(pid, 1, 70, 100, True, 3) != base
    assert compute_policy_commitment_v2(pid, 1, 70, 100, False, 7) != base

    with pytest.raises(ValueError):
        compute_policy_commitment_v2(pid, 0, 70, 100, False, 3)
    with pytest.raises(ValueError):
        compute_policy_commitment_v2(pid, 1, 101, 100, False, 3)
    with pytest.raises(ValueError):
        compute_policy_commitment_v2(pid, 1, 70, 100, False, 0)


def test_v2_manifest_canonicalization_validation_and_v1_rejection():
    m = build_v2_artifact_manifest()
    validate_v2_artifact_manifest(m)
    assert canonical_manifest_json(m) == canonical_manifest_json(copy.deepcopy(m))
    assert m["manifest_digest"] == compute_manifest_digest(m)
    assert all(a["artifact_status"] == "pending_milestone_5c" and a["compiled_artifact_sha256"] is None for a in m["artifacts"])

    # Altering a field without updating digest fails
    tampered = copy.deepcopy(m)
    tampered["circuit_version"] = "2.0.1"
    with pytest.raises(ValueError, match="digest mismatch"):
        validate_v2_artifact_manifest(tampered)

    # Mixing V1 family fails
    v1_mix = copy.deepcopy(m)
    v1_mix["circuit_family"] = "v1_fixed_32"
    v1_mix["manifest_digest"] = compute_manifest_digest(v1_mix)
    with pytest.raises(ValueError, match="circuit_family"):
        validate_v2_artifact_manifest(v1_mix)

    # Unsupported protocol version fails
    bad_ver = copy.deepcopy(m)
    bad_ver["protocol_version"] = "1.0"
    bad_ver["manifest_digest"] = compute_manifest_digest(bad_ver)
    with pytest.raises(ValueError, match="protocol_version"):
        validate_v2_artifact_manifest(bad_ver)
