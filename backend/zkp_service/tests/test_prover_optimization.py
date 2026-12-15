import os
import tempfile
import tomllib
import uuid
from unittest.mock import MagicMock, patch

import pytest

from shared.crypto.config import CryptoProfile, get_crypto_profile
from shared.crypto.smt import SparseMerkleTree
from zkp_service.app.services.prover_service import (
    ProverService,
    ProvingMetrics,
    _build_segment_inputs,
    _format_prover_toml,
    get_chunk_worker_count,
)


def test_canonical_segment_dir_resolution_native_and_docker():
    os.environ["CRYPTO_PROFILE"] = "prod"
    profile = get_crypto_profile()
    for seg in ("segment_init_32", "segment_mid_32", "segment_final_32"):
        seg_dir = profile.get_segment_dir(seg)
        assert "MASTER_SEGMENT_32" in seg_dir
        assert os.path.isfile(os.path.join(seg_dir, "Nargo.toml"))
        assert os.path.isfile(os.path.join(seg_dir, "src", "main.nr"))
        assert os.path.isfile(os.path.join(seg_dir, "target", f"{seg}.json"))
        assert os.path.isfile(os.path.join(seg_dir, "target", "vk"))

    # Simulated Docker bind-mount layout where segment_init_32 is mounted directly at root
    with tempfile.TemporaryDirectory() as tmp:
        legacy = os.path.join(tmp, "segment_init_32")
        os.makedirs(legacy)
        assert CryptoProfile.resolve_segment_dir(tmp, "segment_init_32") == legacy

    # Missing directory defaults to canonical MASTER_SEGMENT_32 path
    with tempfile.TemporaryDirectory() as tmp:
        expected = os.path.join(tmp, "MASTER_SEGMENT_32", "segment_init_32")
        assert CryptoProfile.resolve_segment_dir(tmp, "segment_init_32") == expected


def test_prover_resolve_segment_source_dir_uses_profile():
    os.environ["CRYPTO_PROFILE"] = "prod"
    prover = ProverService(MagicMock())
    vk, js, root = prover._profile.get_artifact_paths("segment_init_32")
    resolved = prover._resolve_segment_source_dir("segment_init_32", js, root)
    assert resolved == prover._profile.get_segment_dir("segment_init_32")
    assert "MASTER_SEGMENT_32" in resolved


def test_direct_acvm_inputs_match_toml_roundtrip_equivalence():
    chunk_comps = [{"hash": i + 100, "score": i % 5, "presence": i % 2} for i in range(32)]
    merkle_paths = [[j + 1 for j in range(10)] for _ in range(32)]
    smt_paths = [[(i * 256 + b) for b in range(256)] for i in range(32)]
    hash_in_array = [1000 + i for i in range(32)]

    for seg_idx in (0, 3, 7):
        direct = _build_segment_inputs(
            chunk_comps, merkle_paths, smt_paths,
            chunk_index=5, seg_idx=seg_idx,
            hash_in=0xAAA, hash_out=0xBBB, hash_in_array=hash_in_array,
            sbom_root="0x111", vul_db_root="0x222", policy_hash="0x333",
            policy_max_cvss=70, comp_commit=0x444,
        )
        toml_str = _format_prover_toml(direct)
        raw_toml = tomllib.loads(toml_str)
        roundtrip = {}
        for k, v in raw_toml.items():
            if k in ("chunk_index", "policy_max_cvss", "segment_index"):
                roundtrip[k] = int(v)
            elif k in ("scores", "presence"):
                roundtrip[k] = [int(x) for x in v]
            else:
                roundtrip[k] = v
        assert direct == roundtrip


def test_prepare_chunk_witness_materials_avoids_redundant_smt_calls():
    os.environ["CRYPTO_PROFILE"] = "prod"
    prover = ProverService(MagicMock())
    smt = MagicMock()
    smt.get_path.return_value = [0] * 256
    chunk_comps = [{"hash": i + 1, "score": 0, "presence": 0} for i in range(32)]
    comp_commit, paths, intermediates, commits = prover._prepare_chunk_witness_materials(chunk_comps, smt)
    assert smt.get_path.call_count == 32
    assert len(paths) == 32
    assert len(intermediates) == 32
    assert len(commits) == 9
    assert isinstance(comp_commit, int)


def test_acvm_fast_path_skips_asset_copying_and_uses_immutable_artifacts():
    os.environ["CRYPTO_PROFILE"] = "prod"
    prover = ProverService(MagicMock())
    prover.last_job_metrics = ProvingMetrics(job_id="test-job")

    chunk_comps = [{"hash": i + 1, "score": 0, "presence": 0} for i in range(32)]
    merkle_paths = [[0] * 10 for _ in range(32)]
    smt_paths = [[0] * 256 for _ in range(32)]

    def fake_run(cmd, cwd, timeout, **kwargs):
        # Create expected witness or proof output depending on command
        if "execute_acvm.mjs" in " ".join(cmd):
            witness_out = cmd[-1]
            with open(witness_out, "wb") as wf:
                wf.write(b"\x1f\x8b" + b"0" * 120)
        elif "prove" in cmd:
            out_idx = cmd.index("-o") + 1
            with open(cmd[out_idx], "wb") as pf:
                pf.write(b"p" * 2304)
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("zkp_service.app.services.prover_service.build_toolchain_command", side_effect=lambda tool, args: [tool] + list(args)), \
         patch("zkp_service.app.services.prover_service.run_toolchain_command", side_effect=fake_run) as mock_run, \
         patch("zkp_service.crypto_runtime.acvm_adapter.resolve_node_command", return_value=(["node"], False)), \
         patch("shutil.copy") as mock_copy, \
         patch("shutil.copytree") as mock_copytree:
        ok, b64, h = prover._run_segment_proving_off_db(
            uuid.uuid4(), "segment_init_32", chunk_comps, merkle_paths, smt_paths,
            0, 0, 0x1, 0x2, [0] * 32, "0xsbom", "0xvuln", "0xpol", 70, 0x999,
        )

    assert ok is True
    assert b64 is not None and len(h) == 64
    assert mock_copy.call_count == 0
    assert mock_copytree.call_count == 0
    assert mock_run.call_count == 3  # node ACVM + bb prove + bb verify (no nargo fallback)
    summary = prover.last_job_metrics.summary()
    assert summary["subprocess_launches"] == 3
    assert "acvm_witness_gen" in summary["stage_wall_ms"]
    assert "bb_prove" in summary["stage_wall_ms"]
    assert "bb_self_verify" in summary["stage_wall_ms"]
    assert "acvm_witness_gen" in summary["stage_cumulative_ms"]


def test_chunk_worker_count_bounds(monkeypatch):
    monkeypatch.delenv("ZKP_CHUNK_WORKERS", raising=False)
    assert get_chunk_worker_count() == 2
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "0")
    assert get_chunk_worker_count() == 1
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "99")
    assert get_chunk_worker_count() == 8
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "4")
    assert get_chunk_worker_count() == 4


def test_bounded_chunk_parallelism_and_failure_propagation(monkeypatch):
    os.environ["CRYPTO_PROFILE"] = "prod"
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "4")

    mock_session = MagicMock()
    prover = ProverService(mock_session)
    prover._repo = MagicMock()
    prover.last_job_metrics = ProvingMetrics(job_id="par-job", worker_count=4)

    job_id = uuid.uuid4()
    chunks = []
    for ci in range(4):
        c = MagicMock()
        c.id = uuid.uuid4()
        c.chunk_index = ci
        c.component_start = ci * 32
        c.segments = [MagicMock(id=uuid.uuid4(), segment_index=si) for si in range(8)]
        chunks.append(c)

    job_mock = MagicMock(id=job_id, chunks=chunks, status="completed")
    prover._repo.get_job_with_chunks.return_value = job_mock
    prover._repo.update_job_status.return_value = job_mock

    padded = [{"hash": i + 1, "score": 0, "presence": 0} for i in range(1024)]
    smt = SparseMerkleTree(256)

    def fake_off_db(seg_id, circuit_name, *args, **kwargs):
        return True, "AAAA", "deadbeef" * 8

    with patch.object(prover, "_run_segment_proving_off_db", side_effect=fake_off_db), \
         patch.object(prover, "_archive_proofs", return_value="archhash") as mock_arch:
        res = prover.generate_all_chunk_proofs(job_id, padded, smt, "0xs", "0xv", "0xp", 70)

    assert res is job_mock
    assert prover._repo.update_segment_artifact.call_count == 32  # 4 chunks * 8 segments
    assert mock_arch.call_count == 1

    # Verify failure propagation stops job and skips archiving
    prover._repo.reset_mock()
    def fail_chunk2(seg_id, circuit_name, chunk_comps, chunk_merkle, chunk_smt, chunk_index, *args, **kwargs):
        if chunk_index == 2:
            return False, None, None
        return True, "AAAA", "deadbeef" * 8

    with patch.object(prover, "_run_segment_proving_off_db", side_effect=fail_chunk2), \
         patch.object(prover, "_archive_proofs") as mock_arch_fail:
        prover.generate_all_chunk_proofs(job_id, padded, smt, "0xs", "0xv", "0xp", 70)

    assert mock_arch_fail.call_count == 0
    prover._repo.update_job_status.assert_called_with(job_id, "failed", error_message="Chunk 2 failed")


def test_worker_failures_acvm_bb_prove_self_verify_and_subsequent_job(monkeypatch):
    """
    Validate Objective A & B:
    - Failure in ACVM (+ fallback), bb prove, and bb self-verify each fail closed
    - Incomplete chunk results are not persisted
    - Subsequent job executes cleanly after a failed job
    - ProvingMetrics separates wall-clock from cumulative concurrent worker time
    """
    import threading
    import time
    from zkp_service.app.services.prover_service import _terminate_active_processes

    os.environ["CRYPTO_PROFILE"] = "prod"
    monkeypatch.setenv("ZKP_CHUNK_WORKERS", "2")

    # 1. Stage-specific failure modes (ACVM+fallback, bb prove, bb self_verify)
    for fail_stage in ("acvm_and_nargo", "bb_prove", "bb_verify"):
        prover = ProverService(MagicMock())
        prover.last_job_metrics = ProvingMetrics(job_id=f"fail-{fail_stage}", worker_count=2)
        chunk_comps = [{"hash": i + 1, "score": 0, "presence": 0} for i in range(32)]
        merkle_paths = [[0] * 10 for _ in range(32)]
        smt_paths = [[0] * 256 for _ in range(32)]

        def fake_stage_run(cmd, cwd, timeout, **kwargs):
            s = " ".join(cmd)
            if "execute_acvm.mjs" in s:
                if fail_stage == "acvm_and_nargo":
                    return MagicMock(returncode=1, stdout="", stderr="acvm fail")
                with open(cmd[-1], "wb") as wf:
                    wf.write(b"\x1f\x8b" + b"0" * 120)
                return MagicMock(returncode=0, stdout="", stderr="")
            if "nargo" in s:
                return MagicMock(returncode=1, stdout="", stderr="nargo fail")
            if "prove" in cmd:
                if fail_stage == "bb_prove":
                    return MagicMock(returncode=1, stdout="", stderr="prove fail")
                with open(cmd[cmd.index("-o") + 1], "wb") as pf:
                    pf.write(b"p" * 2304)
                return MagicMock(returncode=0, stdout="", stderr="")
            if "verify" in cmd:
                return MagicMock(returncode=1 if fail_stage == "bb_verify" else 0, stdout="", stderr="verify fail")
            return MagicMock(returncode=0, stdout="", stderr="")

        with patch("zkp_service.app.services.prover_service.build_toolchain_command", side_effect=lambda tool, args: [tool] + list(args)), \
             patch("zkp_service.app.services.prover_service.run_toolchain_command", side_effect=fake_stage_run), \
             patch("zkp_service.crypto_runtime.acvm_adapter.resolve_node_command", return_value=(["node"], False)):
            ok, b64, h = prover._run_segment_proving_off_db(
                uuid.uuid4(), "segment_init_32", chunk_comps, merkle_paths, smt_paths,
                0, 0, 0x1, 0x2, [0] * 32, "0xs", "0xv", "0xp", 70, 0x9,
            )
        assert ok is False and b64 is None and h is None

    # 2. Active process termination on cancellation (no orphan subprocesses)
    mock_proc_running = MagicMock()
    mock_proc_running.poll.return_value = None
    active = {mock_proc_running}
    killed = _terminate_active_processes(active, threading.Lock())
    assert killed == 1
    mock_proc_running.kill.assert_called_once()

    # 3. Overlapping intervals in ProvingMetrics are NOT double-counted in stage_wall_ms
    pm = ProvingMetrics(job_id="overlap", worker_count=2)
    base = pm.t0_mono
    pm.record("bb_prove", 100.0, start_mono=base + 0.01, end_mono=base + 0.11)
    pm.record("bb_prove", 100.0, start_mono=base + 0.01, end_mono=base + 0.11)
    summary = pm.summary()
    assert summary["stage_cumulative_ms"]["bb_prove"] == 200.0
    assert summary["stage_wall_ms"]["bb_prove"] == 100.0

    # 4. Subsequent job succeeds cleanly after a failed job
    prover2 = ProverService(MagicMock())
    prover2._repo = MagicMock()
    prover2.last_job_metrics = ProvingMetrics(job_id="job-seq", worker_count=2)
    padded = [{"hash": i + 1, "score": 0, "presence": 0} for i in range(1024)]
    smt = SparseMerkleTree(256)
    chunks = [MagicMock(id=uuid.uuid4(), chunk_index=ci, component_start=ci * 32, segments=[MagicMock(id=uuid.uuid4(), segment_index=si) for si in range(8)]) for ci in range(2)]
    job_ok = MagicMock(id=uuid.uuid4(), chunks=chunks, status="completed")
    prover2._repo.get_job_with_chunks.return_value = job_ok
    prover2._repo.update_job_status.return_value = job_ok
    with patch.object(prover2, "_run_segment_proving_off_db", return_value=(True, "AAAA", "deadbeef" * 8)), \
         patch.object(prover2, "_archive_proofs", return_value="archhash"):
        res = prover2.generate_all_chunk_proofs(job_ok.id, padded, smt, "0xs", "0xv", "0xp", 70)
    assert res is job_ok
    assert prover2._repo.update_segment_artifact.call_count == 16
