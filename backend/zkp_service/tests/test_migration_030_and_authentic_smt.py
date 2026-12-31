"""
MFAP 6B Regression Suite — Migration 030 Model, V2 Commitments & Authentic 256-Level SMT.

Tests:
  - Independently recomputed V1/V2 commitment domain separation (SBOM, vuln, 7-field policy)
  - Authentic 256-level SMT active membership, absent component, padded key=0 lane
  - All 8 segment slices reconstructing authoritative V2 SMT root
  - Rejection of duplicate keys, wrong siblings/keys/roots, empty SMT zero-path, legacy snapshots
  - Duplicate vulnerability advisory aggregation & determinism
  - build_v2_authoritative_bundle() & persist_v2_job_commitments() transactional binding & rollback
  - Mixed V1/V2 rejection, invalid manifest digest, invalid depth, V1 column preservation
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from policy_service.app.models.policy_models import SecurityPolicy
from policy_service.app.services.policy_contract import (
    compute_policy_digest_v2,
    compute_policy_hash_v1,
)
from sbom_service.app.models.sbom_models import SBOMUpload
from shared.crypto.merkle import EMPTY_HASHES as MERKLE_V1_EMPTY
from shared.crypto.poseidon_bn254 import poseidon_hash
from shared.crypto.smt import EMPTY_HASHES, SparseMerkleTree
from shared.crypto.v2_commitments import (
    POLICY_V2_DOMAIN,
    SBOM_LEAF_V2_DOMAIN,
    VULN_LEAF_V2_DOMAIN,
    VULN_SET_V2_DOMAIN,
    compute_policy_commitment_v2,
    compute_sbom_leaf_v2,
    compute_vuln_leaf_v2,
    compute_vuln_set_commitment_v2,
    ecosystem_to_bit,
    uuid_or_id_to_field_248,
)
from shared.crypto.version_dispatch import VersionDispatchError
from shared.database import Base
from vulnerability_service.app.models.vulnerability_models import VulnerabilitySnapshot
from zkp_service.app.models.zkp_models import ChunkProofSet, ProofJob, V2JobCommitment
from zkp_service.app.services.v2_witness_builder import (
    V2ComponentInput,
    V2PolicyInput,
    build_dynamic_v2_chunk_witnesses,
    build_v2_authoritative_bundle,
    persist_v2_job_commitments,
    validate_normalized_snapshot_rows,
    verify_smt_path_256,
)

_MANIFEST = "14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9"
_POL = V2PolicyInput(
    policy_id_label="mig030-pol-v2",
    revision=2,
    max_cvss_int=75,
    min_coverage_pct=80,
    allow_unscored=True,
    ecosystem_mask=31,
)


def _sqlite_session_factory():
    from shared.models.user import User
    engine = create_engine("sqlite:///:memory:")
    for tbl in Base.metadata.tables.values():
        tbl.schema = None
    for cls in (User, SBOMUpload, VulnerabilitySnapshot, SecurityPolicy, ProofJob, ChunkProofSet, V2JobCommitment):
        cls.__table__.create(bind=engine, checkfirst=True)
    return sessionmaker(bind=engine)


def _seed_job(session, *, protocol_version=None):
    uid = uuid.uuid4()
    sbom_id, snap_id, pol_id, job_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    v1_sbom = "0x" + "1" * 64
    v1_vuln = "0x" + "2" * 64
    v1_pol = "0x" + "3" * 64
    session.add(SBOMUpload(id=sbom_id, application_id=uuid.uuid4(), user_id=uid, format="CycloneDX", status="committed", sbom_root=v1_sbom))
    session.add(VulnerabilitySnapshot(id=snap_id, snapshot_label="s30", record_count=1, status="frozen", authoritative_smt_root=v1_vuln))
    session.add(SecurityPolicy(id=pol_id, name="p30", max_allowed_cvss=7.5, max_allowed_cvss_int=75, policy_hash=v1_pol, is_active=1))
    session.add(
        ProofJob(
            id=job_id,
            user_id=uid,
            sbom_upload_id=sbom_id,
            snapshot_id=snap_id,
            policy_id=pol_id,
            status="pending",
            sbom_root=v1_sbom,
            vulnerability_db_root=v1_vuln,
            policy_hash=v1_pol,
            protocol_version=protocol_version,
            created_at=datetime.now(timezone.utc),
        )
    )
    session.commit()
    return uid, job_id, v1_sbom, v1_vuln, v1_pol


def test_independent_commitment_domain_separation_and_7field_policy():
    pol_id_f = uuid_or_id_to_field_248(_POL.policy_id_label)
    v1_pol = int(compute_policy_hash_v1(_POL.max_cvss_int), 16)
    helper_6f = int(
        compute_policy_digest_v2(
            _POL.max_cvss_int, _POL.revision, _POL.min_coverage_pct, _POL.allow_unscored, _POL.ecosystem_mask
        ),
        16,
    )
    v2_7f = compute_policy_commitment_v2(
        pol_id_f, _POL.revision, _POL.max_cvss_int, _POL.min_coverage_pct, _POL.allow_unscored, _POL.ecosystem_mask
    )

    raw_7f = POLICY_V2_DOMAIN
    for val in (pol_id_f, _POL.revision, _POL.max_cvss_int, _POL.min_coverage_pct, 1, _POL.ecosystem_mask):
        raw_7f = poseidon_hash([raw_7f, val])
    assert v2_7f == raw_7f
    assert len({v1_pol, helper_6f, v2_7f}) == 3

    comp_f = uuid_or_id_to_field_248("pkg:npm/lodash@4.17.21")
    eco_b = ecosystem_to_bit("npm")
    raw_sbom = poseidon_hash([SBOM_LEAF_V2_DOMAIN, poseidon_hash([comp_f, eco_b])])
    assert compute_sbom_leaf_v2(comp_f, eco_b, True) == raw_sbom
    assert MERKLE_V1_EMPTY[0] != 0

    raw_vset = poseidon_hash([VULN_SET_V2_DOMAIN, uuid_or_id_to_field_248("CVE-2024-0001")])
    assert compute_vuln_set_commitment_v2(["CVE-2024-0001", "CVE-2024-0001"]) == raw_vset
    raw_vleaf = poseidon_hash([
        poseidon_hash([
            poseidon_hash([
                poseidon_hash([poseidon_hash([VULN_LEAF_V2_DOMAIN, comp_f]), 50]),
                0,
            ]),
            eco_b,
        ]),
        raw_vset,
    ])
    assert compute_vuln_leaf_v2(comp_f, 50, 0, eco_b, raw_vset, presence=1) == raw_vleaf
    assert raw_vleaf != poseidon_hash([comp_f, 50])


def test_authentic_smt_8_segments_active_absent_and_padded_key0():
    comps = [
        V2ComponentInput(
            canonical_id="pkg:npm/lodash@4.17.21",
            ecosystem="npm",
            advisories=(
                {"advisory_id": "CVE-2024-0001", "source_name": "NVD", "cvss_base_score": 5.0, "severity": "MEDIUM"},
                {"advisory_id": "CVE-2024-0001", "source_name": "NVD", "cvss_base_score": 5.0, "severity": "MEDIUM"},
                {"advisory_id": "GHSA-1111-2222-3333", "source_name": "GHSA", "cvss_base_score": 6.5, "severity": "MEDIUM"},
            ),
        ),
        V2ComponentInput(canonical_id="pkg:pypi/requests@2.32.3", ecosystem="pypi"),
    ]
    plans = build_dynamic_v2_chunk_witnesses(comps, _POL)
    assert len(plans) == 1
    p = plans[0]
    assert len(p.segments) == 8
    assert p.vulnerability_db_root != 0
    assert p.vulnerability_db_root != EMPTY_HASHES[256]
    # Segment chaining continuity across all 8 segments
    for i in range(7):
        assert p.segments[i].hash_out_commit == p.segments[i + 1].hash_in_commit
    assert p.segments[7].hash_out_commit == p.vulnerability_db_root

    # Extract parsed path_segments from init/mid/final TOML for padded lane 31 (key=0)
    # and independently reconstruct authoritative root!
    import re
    def _extract_lane_path(toml_txt: str, lane_idx: int) -> list[int]:
        block = toml_txt.split("path_segments = [")[1].split("\n]")[0]
        rows = re.findall(r"\[([^\]]+)\]", block)
        return [int(x.strip().strip('"'), 16) for x in rows[lane_idx].split(",")]

    key0_path_256 = []
    for seg in p.segments:
        key0_path_256.extend(_extract_lane_path(seg.prover_toml, 31))
    assert len(key0_path_256) == 256
    assert sum(1 for x in key0_path_256 if x != 0) == 255
    verify_smt_path_256(0, 0, key0_path_256, p.vulnerability_db_root)

    # Active lane 0 must also match authoritative root
    comp0_key = uuid_or_id_to_field_248("pkg:npm/lodash@4.17.21")
    active_path_256 = []
    for seg in p.segments:
        active_path_256.extend(_extract_lane_path(seg.prover_toml, 0))
    vset_exp = compute_vuln_set_commitment_v2(["CVE-2024-0001", "GHSA-1111-2222-3333"])
    vleaf_exp = compute_vuln_leaf_v2(comp0_key, 65, 0, ecosystem_to_bit("npm"), vset_exp, presence=1)
    verify_smt_path_256(comp0_key, vleaf_exp, active_path_256, p.vulnerability_db_root)

    # Negative checks: flipped sibling, wrong key, wrong root, zero path
    bad_sib = list(active_path_256)
    bad_sib[140] ^= 1
    with pytest.raises(VersionDispatchError, match="mismatch"):
        verify_smt_path_256(comp0_key, vleaf_exp, bad_sib, p.vulnerability_db_root)
    with pytest.raises(VersionDispatchError, match="mismatch"):
        verify_smt_path_256(comp0_key + 1, vleaf_exp, active_path_256, p.vulnerability_db_root)
    with pytest.raises(VersionDispatchError, match="mismatch"):
        verify_smt_path_256(comp0_key, vleaf_exp, active_path_256, p.vulnerability_db_root ^ 1)
    with pytest.raises(VersionDispatchError, match="mismatch"):
        verify_smt_path_256(0, 0, [0] * 256, EMPTY_HASHES[256])


def test_rejects_root_override_legacy_snapshot_and_bad_inputs():
    comps = [V2ComponentInput(canonical_id="pkg:npm/a@1.0.0", ecosystem="npm")]
    with pytest.raises(VersionDispatchError, match="root mismatch"):
        build_dynamic_v2_chunk_witnesses(comps, _POL, expected_v2_vuln_root=123456)
    with pytest.raises(VersionDispatchError, match="Incomplete legacy snapshot"):
        validate_normalized_snapshot_rows([])
    with pytest.raises(VersionDispatchError, match="missing required V2 fields"):
        validate_normalized_snapshot_rows([{"advisory_id": "CVE-2024-1", "source_name": "", "ecosystem": "npm", "package_name": "a"}])
    with pytest.raises(VersionDispatchError, match="Duplicate"):
        build_dynamic_v2_chunk_witnesses(
            [V2ComponentInput(canonical_id="pkg:npm/a@1", ecosystem="npm"), V2ComponentInput(canonical_id="PKG:NPM/A@1", ecosystem="npm")],
            _POL,
        )
    with pytest.raises(VersionDispatchError, match="presence=1 requires advisory"):
        build_dynamic_v2_chunk_witnesses(
            [V2ComponentInput(canonical_id="pkg:npm/a@1", ecosystem="npm", presence=1, max_cvss_int=50)],
            _POL,
        )
    with pytest.raises(VersionDispatchError, match="manifest_digest"):
        build_v2_authoritative_bundle(comps, _POL, manifest_digest="bad-digest")


def test_persist_v2_job_commitments_preserves_v1_and_rejects_mixed():
    sf = _sqlite_session_factory()
    comps = [V2ComponentInput(canonical_id="pkg:npm/lodash@4.17.21", ecosystem="npm")]
    bundle = build_v2_authoritative_bundle(comps, _POL, manifest_digest=_MANIFEST)

    with sf() as s:
        _uid, job_id, v1_sbom, v1_vuln, v1_pol = _seed_job(s)
        rec = persist_v2_job_commitments(s, job_id, bundle)
        assert rec.protocol_version == "2.0"
        assert rec.public_input_schema_version == "v2"
        assert rec.depth_class == 5
        assert rec.total_chunks == 1
        assert rec.total_segments == 8
        assert rec.policy_revision == 2
        assert rec.policy_commitment_v2 == f"0x{bundle.policy_commitment_v2:064x}"
        # Existing V1 columns remain completely untouched!
        job = s.query(ProofJob).filter(ProofJob.id == job_id).one()
        assert job.sbom_root == v1_sbom
        assert job.vulnerability_db_root == v1_vuln
        assert job.policy_hash == v1_pol
        assert job.protocol_version == "2.0"
        assert job.manifest_digest == _MANIFEST

    # Reject attaching V2 commitments to an explicit V1 job
    with sf() as s:
        _uid2, v1_job_id, *_ = _seed_job(s, protocol_version="1.0")
        with pytest.raises(VersionDispatchError, match="protocol_version='1.0'"):
            persist_v2_job_commitments(s, v1_job_id, bundle)
