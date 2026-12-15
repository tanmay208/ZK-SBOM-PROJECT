"""
V2 Cryptographic Commitments & Canonical Aggregation Helpers (Milestone 5B).

Implements the exact MP48/MP49/MP49A V2 specifications over BN254 Poseidon
without altering any V1 cryptographic behavior (`MASTER_SEGMENT_32/`,
`component_hash.py`, `smt.py`, or `policy_contract.py` V1 paths).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from shared.crypto.poseidon_bn254 import BN254_PRIME, poseidon_hash

# ---------------------------------------------------------------------------
# V2 Domain Separation Constants (ASCII hex, strictly < BN254_PRIME)
# ---------------------------------------------------------------------------
SBOM_LEAF_V2_DOMAIN = 0x53424F4D5F4C4541465F5632      # "SBOM_LEAF_V2"
VULN_LEAF_V2_DOMAIN = 0x56554C4E5F4C4541465F5632      # "VULN_LEAF_V2"
VULN_SET_V2_DOMAIN = 0x56554C4E5F5345545F5632         # "VULN_SET_V2"
POLICY_V2_DOMAIN = 0x504F4C4943595F5632               # "POLICY_V2"
CIRCUIT_VERSION_TAG_V2 = 0x5A4B53424F4D5F5632         # "ZKSBOM_V2"

ECOSYSTEM_BITS: dict[str, int] = {
    "npm": 1,
    "pypi": 2,
    "maven": 4,
    "golang": 8,
    "go": 8,
    "cargo": 16,
}
VALID_ECO_BITS = frozenset({1, 2, 4, 8, 16})


def _validate_field(value: int, name: str = "field") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    if not (0 <= value < BN254_PRIME):
        raise ValueError(f"{name} out of BN254 field range")
    return value


def _validate_eco_bit(eco_bit: int) -> int:
    if isinstance(eco_bit, bool) or not isinstance(eco_bit, int) or eco_bit not in VALID_ECO_BITS:
        raise ValueError(f"eco_bit must be one of {sorted(VALID_ECO_BITS)}, got {eco_bit!r}")
    return eco_bit


def ecosystem_to_bit(ecosystem: str) -> int:
    """Map a supported ecosystem name to its canonical bitmask."""
    if not isinstance(ecosystem, str) or not ecosystem.strip():
        raise ValueError("ecosystem must be a non-empty string")
    bit = ECOSYSTEM_BITS.get(ecosystem.strip().lower())
    if bit is None:
        raise ValueError(f"Unsupported ecosystem: {ecosystem!r}")
    return bit


def uuid_or_id_to_field_248(value: str) -> int:
    """Deterministically encode a UUID or advisory ID into a 248-bit BN254 field element."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Identifier must be a non-empty string")
    digest = hashlib.sha256(value.strip().encode("utf-8")).digest()
    return int.from_bytes(digest[:31], "big")


def compute_sbom_leaf_v2(comp_hash: int, eco_bit: int, is_active: bool = True) -> int:
    """
    Compute authenticated V2 SBOM leaf:
      - Active: Poseidon_2([SBOM_LEAF_V2_DOMAIN, Poseidon_2([comp_hash, eco_bit])])
      - Padded: 0 (requires comp_hash == 0 and eco_bit == 0)
    """
    _validate_field(comp_hash, "comp_hash")
    if not is_active:
        if comp_hash != 0 or eco_bit != 0:
            raise ValueError("Padded SBOM leaf requires comp_hash == 0 and eco_bit == 0")
        return 0
    if comp_hash == 0:
        raise ValueError("Active SBOM leaf requires non-zero comp_hash")
    _validate_eco_bit(eco_bit)
    inner = poseidon_hash([comp_hash, eco_bit])
    return poseidon_hash([SBOM_LEAF_V2_DOMAIN, inner])


def compute_vuln_set_commitment_v2(advisory_ids: Iterable[str]) -> int:
    """
    Compute domain-separated Poseidon-2 chain over deduplicated, sorted advisory IDs.
    Returns 0 for an empty vulnerability set.
    """
    unique_ids = sorted({str(aid).strip() for aid in advisory_ids if isinstance(aid, str) and aid.strip()})
    if not unique_ids:
        return 0
    acc = VULN_SET_V2_DOMAIN
    for aid in unique_ids:
        acc = poseidon_hash([acc, uuid_or_id_to_field_248(aid)])
    return acc


def compute_vuln_leaf_v2(
    comp_hash: int,
    max_cvss: int,
    has_unscored: int,
    eco_bit: int,
    vuln_set_commit: int,
    presence: int = 1,
) -> int:
    """
    Compute authenticated V2 Vulnerability SMT leaf:
      - presence == 0: 0 (requires max_cvss == 0, has_unscored == 0, vuln_set_commit == 0)
      - presence == 1: 5-step Poseidon-2 chain starting with VULN_LEAF_V2_DOMAIN
    """
    _validate_field(comp_hash, "comp_hash")
    if presence not in (0, 1) or isinstance(presence, bool):
        raise ValueError(f"presence must be 0 or 1, got {presence!r}")
    if presence == 0:
        if max_cvss != 0 or has_unscored != 0 or vuln_set_commit != 0:
            raise ValueError("Non-member vulnerability leaf requires zeroed score, unscored flag, and set commit")
        return 0

    if comp_hash == 0:
        raise ValueError("Present vulnerability leaf requires non-zero comp_hash")
    if isinstance(max_cvss, bool) or not isinstance(max_cvss, int) or not (0 <= max_cvss <= 100):
        raise ValueError(f"max_cvss must be in [0, 100], got {max_cvss!r}")
    if has_unscored not in (0, 1) or isinstance(has_unscored, bool):
        raise ValueError(f"has_unscored must be 0 or 1, got {has_unscored!r}")
    _validate_eco_bit(eco_bit)
    _validate_field(vuln_set_commit, "vuln_set_commit")
    if vuln_set_commit == 0:
        raise ValueError("Present vulnerability leaf requires non-zero vuln_set_commit")

    h0 = poseidon_hash([VULN_LEAF_V2_DOMAIN, comp_hash])
    h1 = poseidon_hash([h0, max_cvss])
    h2 = poseidon_hash([h1, has_unscored])
    h3 = poseidon_hash([h2, eco_bit])
    return poseidon_hash([h3, vuln_set_commit])


@dataclass(frozen=True)
class V2VulnAggregate:
    comp_hash: int
    eco_bit: int
    presence: int
    max_cvss: int
    has_unscored: int
    vuln_set_commit: int
    vuln_leaf: int
    advisory_count: int


def aggregate_component_vulnerabilities_v2(
    comp_hash: int,
    eco_bit: int,
    records: Sequence[dict[str, Any]],
) -> V2VulnAggregate:
    """
    Deterministically deduplicate, sort, and aggregate all applicable
    vulnerability records for a component into one authenticated V2 SMT leaf.
    """
    _validate_field(comp_hash, "comp_hash")
    if comp_hash == 0:
        raise ValueError("Component hash must be non-zero for vulnerability aggregation")
    _validate_eco_bit(eco_bit)

    dedup: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in records:
        adv_id = str(rec.get("advisory_id") or "").strip()
        src_name = str(rec.get("source_name") or "").strip()
        if not adv_id or not src_name:
            raise ValueError("Vulnerability record requires non-empty advisory_id and source_name")
        key = (adv_id, src_name)
        if key not in dedup:
            dedup[key] = rec

    if not dedup:
        return V2VulnAggregate(
            comp_hash=comp_hash,
            eco_bit=eco_bit,
            presence=0,
            max_cvss=0,
            has_unscored=0,
            vuln_set_commit=0,
            vuln_leaf=0,
            advisory_count=0,
        )

    ordered = [dedup[k] for k in sorted(dedup.keys())]
    scored_vals: list[int] = []
    has_unscored = 0
    for rec in ordered:
        score = rec.get("cvss_base_score")
        sev = str(rec.get("severity") or "").strip().upper()
        if score is None or sev == "UNKNOWN":
            has_unscored = 1
        else:
            scaled = int(round(float(score) * 10))
            if not (0 <= scaled <= 100):
                raise ValueError(f"Scaled CVSS score out of range [0, 100]: {scaled}")
            scored_vals.append(scaled)

    max_cvss = max(scored_vals) if scored_vals else 0
    vuln_set_commit = compute_vuln_set_commitment_v2(k[0] for k in sorted(dedup.keys()))
    vuln_leaf = compute_vuln_leaf_v2(
        comp_hash=comp_hash,
        max_cvss=max_cvss,
        has_unscored=has_unscored,
        eco_bit=eco_bit,
        vuln_set_commit=vuln_set_commit,
        presence=1,
    )
    return V2VulnAggregate(
        comp_hash=comp_hash,
        eco_bit=eco_bit,
        presence=1,
        max_cvss=max_cvss,
        has_unscored=has_unscored,
        vuln_set_commit=vuln_set_commit,
        vuln_leaf=vuln_leaf,
        advisory_count=len(ordered),
    )


def compute_policy_commitment_v2(
    policy_id_field: int,
    revision: int,
    max_cvss_int: int,
    min_coverage_pct: int,
    allow_unscored: bool,
    ecosystem_mask: int,
) -> int:
    """
    Compute canonical 7-field domain-separated V2 policy commitment:
      POLICY_V2_DOMAIN -> policy_id_field -> revision -> max_cvss_int
      -> min_coverage_pct -> allow_unscored -> ecosystem_mask
    """
    _validate_field(policy_id_field, "policy_id_field")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise ValueError(f"revision must be >= 1, got {revision!r}")
    if isinstance(max_cvss_int, bool) or not isinstance(max_cvss_int, int) or not (0 <= max_cvss_int <= 100):
        raise ValueError(f"max_cvss_int must be in [0, 100], got {max_cvss_int!r}")
    if isinstance(min_coverage_pct, bool) or not isinstance(min_coverage_pct, int) or not (0 <= min_coverage_pct <= 100):
        raise ValueError(f"min_coverage_pct must be in [0, 100], got {min_coverage_pct!r}")
    if isinstance(ecosystem_mask, bool) or not isinstance(ecosystem_mask, int) or not (1 <= ecosystem_mask <= 31):
        raise ValueError(f"ecosystem_mask must be in [1, 31], got {ecosystem_mask!r}")

    unscored_flag = 1 if allow_unscored else 0
    h = poseidon_hash([POLICY_V2_DOMAIN, policy_id_field])
    for val in (revision, max_cvss_int, min_coverage_pct, unscored_flag, ecosystem_mask):
        h = poseidon_hash([h, val])
    return h
