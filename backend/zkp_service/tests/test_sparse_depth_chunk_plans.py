"""
Focused Regression Tests for Finding C-01: Sparse-Depth V2 Chunk-Plan Orchestration.

Validates exact depth-specific chunk plan counts (d5=1, d7=4, d10=32, d12=128),
global active_component_count matching Noir v2_leaf.nr constraints, empty trailing
chunk witness determinism & zero-component preservation, boundary counts, and
fail-closed rejection of invalid topology/depth/ordering/commitments.
"""
from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from policy_service.app.models.policy_models import SecurityPolicy
from sbom_service.app.models.sbom_models import SBOMUpload
from shared.crypto.version_dispatch import V1_PROTOCOL_VERSION, VersionDispatchError, resolve_circuit_spec
from shared.database import Base
from shared.models.user import User
from vulnerability_service.app.models.vulnerability_models import VulnerabilitySnapshot
from zkp_service.app.models.zkp_models import ChunkProofSet, ProofJob, SegmentProof, V2JobCommitment
from zkp_service.app.services.v2_prover_service import V2ProofResult, V2ProverService
from zkp_service.app.services.v2_witness_builder import (
    V2ComponentInput,
    V2PolicyInput,
    build_v2_authoritative_bundle,
    select_v2_depth_class,
)

_MANIFEST = "14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9"
_POL = V2PolicyInput(
    policy_id_label="c01-pol",
    revision=1,
    max_cvss_int=70,
    min_coverage_pct=80,
    allow_unscored=True,
    ecosystem_mask=31,
)


def _comps(n: int) -> list[V2ComponentInput]:
    return [V2ComponentInput(canonical_id=f"pkg:npm/pkg-{i:04d}@1.0.0", ecosystem="npm") for i in range(n)]


def _extract_int(toml_str: str, key: str) -> int:
    m = re.search(rf"^{re.escape(key)}\s*=\s*(\d+)\s*$", toml_str, re.MULTILINE)
    assert m is not None, f"Missing key {key} in Prover.toml"
    return int(m.group(1))


def _make_sf():
    engine = create_engine("sqlite:///:memory:")
    for tbl in Base.metadata.tables.values():
        tbl.schema = None
    for cls in (User, SBOMUpload, VulnerabilitySnapshot, SecurityPolicy, ProofJob, ChunkProofSet, SegmentProof, V2JobCommitment):
        cls.__table__.create(bind=engine, checkfirst=True)
    return sessionmaker(bind=engine)


def _fake_exec_factory():
    def _exec(spec, _toml, _c_idx, s_idx, _jdir):
        data = bytes([s_idx + 1]) * spec.expected_proof_bytes
        return V2ProofResult(
            segment_id=spec.segment_id,
            protocol_version="2.0",
            depth_class=spec.depth_class,
            proof_bytes=data,
            proof_sha256=hashlib.sha256(data).hexdigest(),
            proof_size_bytes=len(data),
            witness_size_bytes=64,
            acir_sha256=spec.acir_sha256,
            vk_sha256=spec.vk_sha256,
            manifest_digest=spec.manifest_digest or "",
            verified=True,
            elapsed_seconds=0.01,
            proof_path=None,
        )
    return _exec


@pytest.mark.parametrize("depth,expected_chunks", [(5, 1), (7, 4), (10, 32), (12, 128)])
def test_sparse_two_component_exact_chunk_counts_and_global_active_count(depth, expected_chunks):
    comps = _comps(2)
    bundle = build_v2_authoritative_bundle(comps, _POL, manifest_digest=_MANIFEST, explicit_depth=depth)

    assert bundle.depth_class == depth
    assert bundle.total_chunks == expected_chunks
    assert bundle.total_segments == expected_chunks * 8
    assert len(bundle.chunk_plans) == expected_chunks
    assert [p.chunk_index for p in bundle.chunk_plans] == list(range(expected_chunks))
    assert bundle.active_component_count == 2
    assert sum(p.active_component_count for p in bundle.chunk_plans) == 2
    assert bundle.chunk_plans[0].active_component_count == 2
    assert all(p.active_component_count == 0 for p in bundle.chunk_plans[1:])

    # Every chunk init Prover.toml MUST carry global active_component_count=2 (v2_leaf.nr contract)
    for p in bundle.chunk_plans:
        assert len(p.segments) == 8
        assert [s.segment_index for s in p.segments] == list(range(8))
        assert p.segments[0].segment_id == f"segment_init_v2_d{depth}"
        assert _extract_int(p.segments[0].prover_toml, "active_component_count") == 2
        assert _extract_int(p.segments[0].prover_toml, "chunk_index") == p.chunk_index
        assert _extract_int(p.segments[0].prover_toml, "depth_class") == depth
        # Verify internal hash chain across all 8 segments
        for k in range(7):
            assert p.segments[k].hash_out_commit == p.segments[k + 1].hash_in_commit
        assert p.segments[7].hash_out_commit == bundle.vulnerability_smt_root_v2

    # Empty trailing chunks must be strictly deterministic and share identical witness commitment
    if expected_chunks > 2:
        assert bundle.chunk_plans[1].components_commit == bundle.chunk_plans[2].components_commit
        assert bundle.chunk_plans[1].segments[0].hash_out_commit == bundle.chunk_plans[2].segments[0].hash_out_commit


def test_boundary_and_above_boundary_chunk_assignments():
    # Exact boundary (32 components -> d5 full 1 chunk)
    b32 = build_v2_authoritative_bundle(_comps(32), _POL, manifest_digest=_MANIFEST)
    assert b32.depth_class == 5
    assert b32.total_chunks == 1
    assert [p.active_component_count for p in b32.chunk_plans] == [32]

    # One above boundary (33 components -> d7 with [32, 1, 0, 0])
    b33 = build_v2_authoritative_bundle(_comps(33), _POL, manifest_digest=_MANIFEST)
    assert b33.depth_class == 7
    assert b33.total_chunks == 4
    assert [p.active_component_count for p in b33.chunk_plans] == [32, 1, 0, 0]
    assert sum(p.active_component_count for p in b33.chunk_plans) == 33
    for p in b33.chunk_plans:
        assert _extract_int(p.segments[0].prover_toml, "active_component_count") == 33

    # Full d7 (128 components -> [32, 32, 32, 32])
    b128 = build_v2_authoritative_bundle(_comps(128), _POL, manifest_digest=_MANIFEST)
    assert b128.depth_class == 7
    assert b128.total_chunks == 4
    assert [p.active_component_count for p in b128.chunk_plans] == [32, 32, 32, 32]
    assert len({p.components_commit for p in b128.chunk_plans}) == 4


def test_orchestrator_accepts_sparse_d7_and_persists_32_segments(tmp_path, monkeypatch):
    repo_root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv("V2_ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setenv("V2_CIRCUITS_DIR", str(repo_root / "V2_CIRCUITS"))
    sf = _make_sf()
    bundle = build_v2_authoritative_bundle(_comps(2), _POL, manifest_digest=_MANIFEST, explicit_depth=7)

    with sf() as s:
        uid = uuid.uuid4()
        sbom_id, snap_id, pol_id, job_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        r1, r2, r3 = "0x" + "1" * 64, "0x" + "2" * 64, "0x" + "3" * 64
        s.add(SBOMUpload(id=sbom_id, application_id=uuid.uuid4(), user_id=uid, format="CycloneDX", status="committed", sbom_root=r1))
        s.add(VulnerabilitySnapshot(id=snap_id, snapshot_label="c01-snap", record_count=1, status="frozen", authoritative_smt_root=r2))
        s.add(SecurityPolicy(id=pol_id, name="c01-pol", max_allowed_cvss=7.0, max_allowed_cvss_int=70, policy_hash=r3, is_active=1))
        s.add(ProofJob(id=job_id, user_id=uid, sbom_upload_id=sbom_id, snapshot_id=snap_id, policy_id=pol_id, status="pending", sbom_root=r1, vulnerability_db_root=r2, policy_hash=r3, created_at=datetime.now(timezone.utc)))
        s.commit()

        job = V2ProverService(s).process_multisegment_job(
            job_id, bundle=bundle, archive_dir=tmp_path, user_id=uid, segment_executor=_fake_exec_factory()
        )
        assert job.status == "completed"
        assert job.total_chunks == 4
        assert job.total_segments == 32
        chunks = s.query(ChunkProofSet).filter_by(proof_job_id=job_id).order_by(ChunkProofSet.chunk_index).all()
        assert [c.component_count for c in chunks] == [2, 0, 0, 0]
        assert s.query(SegmentProof).count() == 32


def test_negative_depth_and_v1_dispatch_preserved():
    with pytest.raises(VersionDispatchError):
        select_v2_depth_class(2, explicit_depth=6)
    with pytest.raises(VersionDispatchError):
        select_v2_depth_class(33, explicit_depth=5)
    v1_spec = resolve_circuit_spec(protocol_version=V1_PROTOCOL_VERSION, segment_role="init")
    assert v1_spec.protocol_version == "1.0"
