"""
Deterministic Python Reference Vectors for V2 Commitments (Milestone 5B).

All outputs are computed deterministically from `v2_commitments.py` and
`component_hash.py` for cross-language verification against Noir 0.32.0.
"""
from __future__ import annotations

from shared.crypto.component_hash import build_canonical_component_json, hash_component
from shared.crypto.v2_commitments import (
    aggregate_component_vulnerabilities_v2,
    compute_policy_commitment_v2,
    compute_sbom_leaf_v2,
    compute_vuln_set_commitment_v2,
    uuid_or_id_to_field_248,
)


def build_reference_vectors() -> dict[str, dict]:
    comp_json = build_canonical_component_json("lodash", "pkg:npm/lodash@4.17.20", "4.17.20")
    comp_hash = hash_component(comp_json)

    # 1. Active & padded SBOM leaves
    sbom_active_npm = compute_sbom_leaf_v2(comp_hash, eco_bit=1, is_active=True)
    sbom_padded = compute_sbom_leaf_v2(0, eco_bit=0, is_active=False)

    # 2. Vulnerability aggregation: empty, single, multi, duplicate, mixed scored+unscored
    agg_empty = aggregate_component_vulnerabilities_v2(comp_hash, 1, [])
    agg_single = aggregate_component_vulnerabilities_v2(
        comp_hash,
        1,
        [{"advisory_id": "CVE-2021-23337", "source_name": "NVD", "cvss_base_score": 7.2, "severity": "HIGH"}],
    )
    agg_multi = aggregate_component_vulnerabilities_v2(
        comp_hash,
        1,
        [
            {"advisory_id": "CVE-2021-23337", "source_name": "NVD", "cvss_base_score": 7.2, "severity": "HIGH"},
            {"advisory_id": "CVE-2020-8203", "source_name": "OSV", "cvss_base_score": 7.4, "severity": "HIGH"},
            {"advisory_id": "CVE-2021-23337", "source_name": "NVD", "cvss_base_score": 7.2, "severity": "HIGH"},  # dup
        ],
    )
    agg_mixed_unscored = aggregate_component_vulnerabilities_v2(
        comp_hash,
        2,  # pypi
        [
            {"advisory_id": "CVE-2023-1000", "source_name": "NVD", "cvss_base_score": 5.0, "severity": "MEDIUM"},
            {"advisory_id": "GHSA-unscored-1", "source_name": "GITHUB", "cvss_base_score": None, "severity": "UNKNOWN"},
        ],
    )

    # 3. Policy commitment v2
    policy_id_field = 0x000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F
    policy_commit = compute_policy_commitment_v2(
        policy_id_field=policy_id_field,
        revision=2,
        max_cvss_int=70,
        min_coverage_pct=100,
        allow_unscored=False,
        ecosystem_mask=3,
    )

    return {
        "comp_hash": {"comp_json": comp_json, "value": f"0x{comp_hash:064x}"},
        "sbom_leaf_active_npm": {"comp_hash": f"0x{comp_hash:064x}", "eco_bit": 1, "value": f"0x{sbom_active_npm:064x}"},
        "sbom_leaf_padded": {"value": f"0x{sbom_padded:064x}"},
        "vuln_agg_empty": {"leaf": f"0x{agg_empty.vuln_leaf:064x}", "presence": agg_empty.presence},
        "vuln_agg_single": {
            "advisory_id_field": f"0x{uuid_or_id_to_field_248('CVE-2021-23337'):064x}",
            "set_commit": f"0x{agg_single.vuln_set_commit:064x}",
            "max_cvss": agg_single.max_cvss,
            "has_unscored": agg_single.has_unscored,
            "leaf": f"0x{agg_single.vuln_leaf:064x}",
        },
        "vuln_agg_multi": {
            "advisory_id_fields": [
                f"0x{uuid_or_id_to_field_248('CVE-2020-8203'):064x}",
                f"0x{uuid_or_id_to_field_248('CVE-2021-23337'):064x}",
            ],
            "set_commit": f"0x{agg_multi.vuln_set_commit:064x}",
            "max_cvss": agg_multi.max_cvss,
            "has_unscored": agg_multi.has_unscored,
            "leaf": f"0x{agg_multi.vuln_leaf:064x}",
            "advisory_count": agg_multi.advisory_count,
        },
        "vuln_agg_mixed_unscored": {
            "advisory_id_fields": [
                f"0x{uuid_or_id_to_field_248('CVE-2023-1000'):064x}",
                f"0x{uuid_or_id_to_field_248('GHSA-unscored-1'):064x}",
            ],
            "set_commit": f"0x{agg_mixed_unscored.vuln_set_commit:064x}",
            "max_cvss": agg_mixed_unscored.max_cvss,
            "has_unscored": agg_mixed_unscored.has_unscored,
            "leaf": f"0x{agg_mixed_unscored.vuln_leaf:064x}",
        },
        "policy_commitment_v2": {
            "policy_id_field": f"0x{policy_id_field:064x}",
            "revision": 2,
            "max_cvss_int": 70,
            "min_coverage_pct": 100,
            "allow_unscored": False,
            "ecosystem_mask": 3,
            "value": f"0x{policy_commit:064x}",
        },
    }
