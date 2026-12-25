"""MP82: Focused tests for in-container non-root V2 runtime executor integration."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from shared.crypto.version_dispatch import (
    CrossVersionError,
    VersionDispatchError,
    resolve_circuit_spec,
)
from zkp_service.app.services.v2_prover_service import (
    DEFAULT_BB_BIN,
    DEFAULT_NARGO_BIN,
    execute_v2_segment_proof_local,
    resolve_v2_toolchain_paths,
    select_v2_crs_dir,
)


def test_default_toolchain_paths_use_non_root_opt():
    assert DEFAULT_NARGO_BIN == "/opt/nargo/bin/nargo"
    assert DEFAULT_BB_BIN == "/opt/bb/bb"
    assert not DEFAULT_NARGO_BIN.startswith("/root/")
    assert not DEFAULT_BB_BIN.startswith("/root/")


def test_resolve_v2_toolchain_paths_fails_closed_on_missing_binaries(monkeypatch, tmp_path):
    monkeypatch.setenv("V2_NARGO_BIN", str(tmp_path / "missing_nargo"))
    monkeypatch.setenv("V2_BB_BIN", str(tmp_path / "missing_bb"))
    with pytest.raises(VersionDispatchError, match="nargo binary missing"):
        resolve_v2_toolchain_paths()


def test_execute_v2_local_rejects_v1_spec():
    v1_spec = resolve_circuit_spec(
        protocol_version="1.0",
        segment_role="init",
        public_input_schema_version="v1",
        verify_hashes=False,
    )
    with pytest.raises(CrossVersionError):
        execute_v2_segment_proof_local(v1_spec, "")


def test_execute_v2_local_fails_closed_when_crs_missing(monkeypatch, tmp_path):
    # Create dummy executable markers so we reach CRS validation cleanly
    fake_nargo = tmp_path / "nargo"
    fake_bb = tmp_path / "bb"
    fake_nargo.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_bb.write_text("#!/bin/sh\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(fake_nargo, 0o755)
        os.chmod(fake_bb, 0o755)
    monkeypatch.setenv("V2_NARGO_BIN", str(fake_nargo))
    monkeypatch.setenv("V2_BB_BIN", str(fake_bb))

    v2_spec = resolve_circuit_spec(
        protocol_version="2.0",
        segment_role="init",
        depth_class=5,
        public_input_schema_version="v2",
        verify_hashes=True,
    )
    empty_crs = tmp_path / "empty_crs"
    empty_crs.mkdir()
    with pytest.raises(VersionDispatchError, match="Missing CRS files"):
        execute_v2_segment_proof_local(v2_spec, "", crs_dir=empty_crs)


def test_select_v2_crs_dir_honors_env_overrides(monkeypatch):
    monkeypatch.setenv("V2_INIT_CRS_DIR", "/opt/bb-crs/init")
    monkeypatch.setenv("V2_SEGMENT_CRS_DIR", "/opt/bb-crs/segment")
    init_spec = resolve_circuit_spec(
        protocol_version="2.0",
        segment_role="init",
        depth_class=5,
        public_input_schema_version="v2",
        verify_hashes=False,
    )
    mid_spec = resolve_circuit_spec(
        protocol_version="2.0",
        segment_role="mid",
        public_input_schema_version="v2",
        verify_hashes=False,
    )
    assert select_v2_crs_dir(init_spec) == Path("/opt/bb-crs/init")
    assert select_v2_crs_dir(mid_spec) == Path("/opt/bb-crs/segment")
