"""
CLOSURE-DEF-05 & CLOSURE-DEF-06 Focused Regression Tests:
  - CLOSURE-DEF-06: SnapshotValidator.validate_provenance strictly rejects missing
    'ecosystems_covered'/'ecosystem' (e.g., typo 'ecosystems') and accepts canonical format.
  - CLOSURE-DEF-05: Dynamic V2 multi-segment witness assembly (depth selection, capacity
    boundaries, canonical ordering, duplicate rejection, init+6mid+final chaining,
    multi-chunk generation, zero circuit changes).
"""
from __future__ import annotations

import json
import uuid
from unittest.mock import MagicMock

import pytest

from shared.crypto.version_dispatch import VersionDispatchError
from vulnerability_service.app.services.snapshot_validator import SnapshotValidator
from zkp_service.app.services.v2_witness_builder import (
    V2ComponentInput,
    V2PolicyInput,
    build_dynamic_v2_chunk_witnesses,
    select_v2_depth_class,
)

_POL = V2PolicyInput(policy_id_label="dyn-pol-v2", revision=1, max_cvss_int=75)


def test_closure_def_06_provenance_rejects_ecosystems_typo_and_accepts_canonical():
    snap_bad = MagicMock(spec=["provenance_json"])
    snap_bad.provenance_json = json.dumps({"ecosystems": ["npm"]})
    ok, ecos, err = SnapshotValidator.validate_provenance(snap_bad)
    assert ok is False
    assert ecos == set()
    assert "ecosystems_covered" in (err or "")

    snap_ok = MagicMock(spec=["provenance_json"])
    snap_ok.provenance_json = json.dumps({"ecosystems_covered": ["npm", "pypi"]})
    ok2, ecos2, err2 = SnapshotValidator.validate_provenance(snap_ok)
    assert ok2 is True
    assert ecos2 == {"npm", "pypi"}
    assert err2 is None


def test_v2_depth_selection_boundaries():
    assert select_v2_depth_class(1) == 5
    assert select_v2_depth_class(32) == 5
    assert select_v2_depth_class(33) == 7
    assert select_v2_depth_class(128) == 7
    assert select_v2_depth_class(129) == 10
    assert select_v2_depth_class(1024) == 10
    assert select_v2_depth_class(1025) == 12
    assert select_v2_depth_class(4096) == 12

    with pytest.raises(VersionDispatchError):
        select_v2_depth_class(0)
    with pytest.raises(VersionDispatchError):
        select_v2_depth_class(4097)
    with pytest.raises(VersionDispatchError):
        select_v2_depth_class(33, explicit_depth=5)
    with pytest.raises(VersionDispatchError):
        select_v2_depth_class(1, explicit_depth=8)


def test_v2_dynamic_witness_single_chunk_full_8_segment_chaining():
    comps = [
        V2ComponentInput(canonical_id="pkg:pypi/requests@2.32.3", ecosystem="pypi"),
        V2ComponentInput(canonical_id="pkg:npm/lodash@4.17.21", ecosystem="npm", max_cvss_int=50, presence=1, vuln_ids=("CVE-2024-0001",)),
    ]
    plans = build_dynamic_v2_chunk_witnesses(comps, _POL)
    assert len(plans) == 1
    p = plans[0]
    assert p.depth_class == 5
    assert p.active_component_count == 2
    assert len(p.segments) == 8
    assert [s.segment_index for s in p.segments] == list(range(8))
    assert p.segments[0].segment_id == "segment_init_v2_d5"
    assert all(p.segments[i].segment_id == "segment_mid_v2" for i in range(1, 7))
    assert p.segments[7].segment_id == "segment_final_v2"
    # Verify exact hash chaining across all 8 segments and identical components_commit
    for i in range(7):
        assert p.segments[i].hash_out_commit == p.segments[i + 1].hash_in_commit
        assert p.segments[i].components_commit == p.components_commit
    assert p.segments[7].components_commit == p.components_commit
    assert "global_sbom_root =" in p.segments[0].prover_toml
    assert "policy_commitment_v2 =" in p.segments[0].prover_toml
    assert "vulnerability_db_root =" in p.segments[7].prover_toml


def test_v2_dynamic_witness_canonical_order_and_multi_chunk_d7():
    comps_a = [V2ComponentInput(canonical_id=f"pkg:npm/pkg-{i:03d}@1.0.0", ecosystem="npm") for i in range(35)]
    comps_b = list(reversed(comps_a))
    plans_a = build_dynamic_v2_chunk_witnesses(comps_a, _POL)
    plans_b = build_dynamic_v2_chunk_witnesses(comps_b, _POL)
    assert len(plans_a) == 4
    assert plans_a[0].depth_class == 7
    assert [p.active_component_count for p in plans_a] == [32, 3, 0, 0]
    assert sum(p.active_component_count for p in plans_a) == 35
    assert plans_a[0].global_sbom_root == plans_b[0].global_sbom_root
    assert all(p.global_sbom_root == plans_a[0].global_sbom_root for p in plans_a)
    assert all(p.policy_commitment_v2 == plans_a[0].policy_commitment_v2 for p in plans_a)


def test_v2_dynamic_witness_rejects_duplicates_and_invalid_inputs():
    dup = [
        V2ComponentInput(canonical_id="pkg:npm/lodash@4.17.21", ecosystem="npm"),
        V2ComponentInput(canonical_id="PKG:NPM/LODASH@4.17.21", ecosystem="npm"),
    ]
    with pytest.raises(VersionDispatchError, match="Duplicate"):
        build_dynamic_v2_chunk_witnesses(dup, _POL)
    with pytest.raises(VersionDispatchError):
        build_dynamic_v2_chunk_witnesses([V2ComponentInput(canonical_id="", ecosystem="npm")], _POL)
    with pytest.raises(VersionDispatchError):
        build_dynamic_v2_chunk_witnesses([V2ComponentInput(canonical_id="pkg:npm/a@1", ecosystem="npm", max_cvss_int=101)], _POL)


def test_closure_def_07_noir_verifier_v2_real_resolve_circuit_spec(tmp_path, monkeypatch):
    """Regression test for CLOSURE-DEF-07: _verify_v2_job must pass segment_role and depth_class."""
    import hashlib
    from pathlib import Path
    from unittest.mock import patch
    from verification_service.app.core.verifier import (
        STRUCTURAL_REJECTION,
        VERIFIED,
        NoirVerifier,
    )

    repo_root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv("V2_ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setenv("V2_CIRCUITS_DIR", str(repo_root / "V2_CIRCUITS"))

    job_id = uuid.uuid4()
    job_dir = tmp_path / str(job_id)
    job_dir.mkdir(parents=True)
    proof_bytes = b"\x01" * 2400
    proof_file = job_dir / "segment_init_v2_d5.proof"
    proof_file.write_bytes(proof_bytes)

    root_a, root_b, pol_h = "0x" + "a" * 64, "0x" + "b" * 64, "0x" + "c" * 64
    job = MagicMock()
    job.id = job_id
    job.status = "completed"
    job.depth_class = 5
    job.sbom_root = root_a
    job.vulnerability_db_root = root_b
    job.policy_hash = pol_h
    job.proof_artifact = str(proof_file)
    job.proof_archive_hash = hashlib.sha256(proof_bytes).hexdigest()

    verifier = NoirVerifier()
    with patch("verification_service.app.core.v2_verifier.verify_v2_segment_proof", return_value=VERIFIED) as mock_bb:
        out = verifier._verify_v2_job(
            job=job,
            chunks=[],
            expected_sbom_root=root_a,
            expected_vulnerability_db_root=root_b,
            expected_policy_hash=pol_h,
        )
        assert out == VERIFIED
        assert mock_bb.call_count == 1
        dispatched_spec = mock_bb.call_args[0][0]
        assert dispatched_spec.segment_id == "segment_init_v2_d5"
        assert dispatched_spec.segment_role == "init"
        assert dispatched_spec.depth_class == 5

    # Mismatched depth_class on ProofJob must fail closed
    job.depth_class = 7
    assert verifier._verify_v2_job(
        job=job,
        chunks=[],
        expected_sbom_root=root_a,
        expected_vulnerability_db_root=root_b,
        expected_policy_hash=pol_h,
    ) == STRUCTURAL_REJECTION

    # Unknown segment stem must fail closed
    unknown_file = job_dir / "segment_unknown_v2.proof"
    unknown_file.write_bytes(proof_bytes)
    job.depth_class = 5
    job.proof_artifact = str(unknown_file)
    assert verifier._verify_v2_job(
        job=job,
        chunks=[],
        expected_sbom_root=root_a,
        expected_vulnerability_db_root=root_b,
        expected_policy_hash=pol_h,
    ) == STRUCTURAL_REJECTION
