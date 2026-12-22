"""Focused unit & boundary tests for Phase 5C-4 V1/V2 versioned dispatch (MP69)."""
from __future__ import annotations

import pytest

from shared.crypto.version_dispatch import (
    CrossVersionError,
    UntrustedArtifactPathError,
    VersionDispatchError,
    dispatch_prove,
    dispatch_verify,
    resolve_circuit_spec,
    select_v2_depth_class,
    validate_proof_for_spec,
    validate_protocol_version,
)


def test_mp69_01_02_03_v1_dispatch_and_hashes():
    for role, expected_id, expected_bytes, expected_pub in (
        ("init", "segment_init_32", 2304, 5),
        ("mid", "segment_mid_32", 2272, 4),
        ("final", "segment_final_32", 2240, 3),
    ):
        spec = resolve_circuit_spec(
            protocol_version="1.0",
            segment_role=role,
            public_input_schema_version="v1",
            verify_hashes=True,
        )
        assert spec.protocol_version == "1.0"
        assert spec.circuit_family == "v1_fixed_32"
        assert spec.segment_id == expected_id
        assert spec.expected_proof_bytes == expected_bytes
        assert spec.num_public_inputs == expected_pub
        assert spec.manifest_digest is None

        calls: list[str] = []
        prove_out = dispatch_prove(
            spec,
            {
                "1.0": lambda s: (calls.append("prove_v1"), s.segment_id)[1],
                "2.0": lambda s: (calls.append("prove_v2"), s.segment_id)[1],
            },
        )
        assert prove_out == expected_id
        assert calls == ["prove_v1"]

        calls.clear()
        verify_out = dispatch_verify(
            spec,
            {
                "1.0": lambda s, p: (calls.append("verify_v1"), True)[1],
                "2.0": lambda s, p: (calls.append("verify_v2"), True)[1],
            },
            b"\x01" * expected_bytes,
            proof_protocol_version="1.0",
            vk_protocol_version="1.0",
            vk_sha256=spec.vk_sha256,
            public_input_schema_version="v1",
        )
        assert verify_out is True
        assert calls == ["verify_v1"]


@pytest.mark.parametrize("depth", [5, 7, 10, 12])
def test_mp69_04_05_v2_init_depth_classes_and_hashes(depth):
    spec = resolve_circuit_spec(
        protocol_version="2.0",
        segment_role="init",
        depth_class=depth,
        public_input_schema_version="v2",
        verify_hashes=True,
    )
    assert spec.protocol_version == "2.0"
    assert spec.circuit_family == "v2_dynamic_depth_32"
    assert spec.segment_id == f"segment_init_v2_d{depth}"
    assert spec.depth_class == depth
    assert spec.num_public_inputs == 8
    assert spec.expected_proof_bytes == 2400
    assert spec.manifest_digest == "14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9"


def test_mp69_06_v2_mid_and_final_dispatch_and_hashes():
    for role, expected_id, expected_bytes, expected_pub in (
        ("mid", "segment_mid_v2", 2304, 5),
        ("final", "segment_final_v2", 2272, 4),
    ):
        spec = resolve_circuit_spec(
            protocol_version="2.0",
            segment_role=role,
            public_input_schema_version="v2",
            verify_hashes=True,
        )
        assert spec.segment_id == expected_id
        assert spec.depth_class is None
        assert spec.expected_proof_bytes == expected_bytes
        assert spec.num_public_inputs == expected_pub
        assert spec.manifest_digest == "14d422691bb2b890da531bd80ffe9c6bf48a1977f381b5dc441c045fe7b67cd9"


@pytest.mark.parametrize("bad_version", [None, "", " ", "1", "2", "1.0 ", "3.0", 2.0, "v2"])
def test_mp69_07_08_missing_or_unsupported_version_rejected(bad_version):
    with pytest.raises(VersionDispatchError):
        validate_protocol_version(bad_version)
    with pytest.raises(VersionDispatchError):
        resolve_circuit_spec(protocol_version=bad_version, segment_role="init", depth_class=5)


def test_mp69_09_unknown_or_mismatched_circuit_rejected():
    with pytest.raises(CrossVersionError):
        resolve_circuit_spec(
            protocol_version="1.0",
            segment_role="init",
            segment_id="segment_init_v2_d5",
        )
    with pytest.raises(CrossVersionError):
        resolve_circuit_spec(
            protocol_version="2.0",
            segment_role="init",
            depth_class=5,
            segment_id="segment_init_32",
        )
    with pytest.raises(VersionDispatchError):
        resolve_circuit_spec(
            protocol_version="2.0",
            segment_role="init",
            depth_class=8,  # unsupported depth
        )
    with pytest.raises(VersionDispatchError):
        resolve_circuit_spec(
            protocol_version="2.0",
            segment_role="init",
            depth_class=None,  # missing depth for V2 init
        )
    with pytest.raises(VersionDispatchError):
        resolve_circuit_spec(
            protocol_version="2.0",
            segment_role="mid",
            depth_class=5,  # mid does not take depth_class
        )
    assert select_v2_depth_class(1) == 5
    assert select_v2_depth_class(32) == 5
    assert select_v2_depth_class(33) == 7
    assert select_v2_depth_class(128) == 7
    assert select_v2_depth_class(1024) == 10
    assert select_v2_depth_class(4096) == 12
    with pytest.raises(VersionDispatchError):
        select_v2_depth_class(4097)


def test_mp69_10_11_12_cross_version_vk_proof_schema_rejected():
    v1_spec = resolve_circuit_spec(protocol_version="1.0", segment_role="init")
    v2_spec = resolve_circuit_spec(protocol_version="2.0", segment_role="init", depth_class=5)

    # MP69-10: V1 proof cannot be verified using a V2 VK
    with pytest.raises(CrossVersionError):
        validate_proof_for_spec(
            v1_spec,
            b"\x01" * v1_spec.expected_proof_bytes,
            proof_protocol_version="1.0",
            vk_protocol_version="2.0",
            vk_sha256=v2_spec.vk_sha256,
        )

    # MP69-11: V2 proof cannot be verified using a V1 VK
    with pytest.raises(CrossVersionError):
        validate_proof_for_spec(
            v2_spec,
            b"\x01" * v2_spec.expected_proof_bytes,
            proof_protocol_version="2.0",
            vk_protocol_version="1.0",
            vk_sha256=v1_spec.vk_sha256,
        )

    # MP69-12: public-input schema mismatch rejected
    with pytest.raises(CrossVersionError):
        resolve_circuit_spec(
            protocol_version="1.0",
            segment_role="init",
            public_input_schema_version="v2",
        )
    with pytest.raises(CrossVersionError):
        validate_proof_for_spec(
            v2_spec,
            b"\x01" * v2_spec.expected_proof_bytes,
            public_input_schema_version="v1",
        )

    # Gzip witness rejected
    with pytest.raises(VersionDispatchError):
        validate_proof_for_spec(v2_spec, b"\x1f\x8b" + b"\x00" * (v2_spec.expected_proof_bytes - 2))

    # Wrong proof byte length rejected
    with pytest.raises(VersionDispatchError):
        validate_proof_for_spec(v2_spec, b"\x01" * v1_spec.expected_proof_bytes)


def test_mp69_13_no_fallback_on_prove_or_verify_failure():
    v2_spec = resolve_circuit_spec(protocol_version="2.0", segment_role="init", depth_class=5)
    v1_called = False

    def fail_v2(*_args, **_kwargs):
        raise RuntimeError("V2 boom")

    def mark_v1(*_args, **_kwargs):
        nonlocal v1_called
        v1_called = True
        return "SHOULD_NOT_RUN"

    with pytest.raises(RuntimeError, match="V2 boom"):
        dispatch_prove(v2_spec, {"1.0": mark_v1, "2.0": fail_v2})
    assert v1_called is False

    with pytest.raises(RuntimeError, match="V2 boom"):
        dispatch_verify(
            v2_spec,
            {"1.0": mark_v1, "2.0": fail_v2},
            b"\x01" * v2_spec.expected_proof_bytes,
            proof_protocol_version="2.0",
            vk_protocol_version="2.0",
            vk_sha256=v2_spec.vk_sha256,
            public_input_schema_version="v2",
        )
    assert v1_called is False


def test_mp69_14_untrusted_override_path_rejected():
    with pytest.raises(UntrustedArtifactPathError):
        resolve_circuit_spec(
            protocol_version="2.0",
            segment_role="init",
            depth_class=5,
            override_path="../../etc/passwd",
        )
    with pytest.raises(UntrustedArtifactPathError):
        resolve_circuit_spec(
            protocol_version="1.0",
            segment_role="final",
            override_path="V2_CIRCUITS/segment_final_v2/target/vk",
        )
