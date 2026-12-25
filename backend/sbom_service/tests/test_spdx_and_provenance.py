"""Phase 5 WS5 (MP74): SPDX 2.2/2.3 parser & SLSA/in-toto provenance verifier tests."""
from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sbom_service.app.services.provenance_verifier import (
    DSSE_IN_TOTO_PAYLOAD_TYPE,
    MAX_PROVENANCE_BYTES,
    dsse_pae,
    verify_dsse_provenance_envelope,
    verify_provenance_statement,
)
from sbom_service.app.services.spdx_parser import SpdxValidationError, parse_spdx_document


def _spdx_doc(version: str = "SPDX-2.3", *, extra_field: bool = False):
    doc = {
        "spdxVersion": version,
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "mp74-sample-sbom",
        "documentNamespace": "https://example.com/spdx/mp74",
        "packages": [
            {
                "SPDXID": "SPDXRef-pkg-b",
                "name": "requests",
                "versionInfo": "2.31.0",
                "supplier": "Organization: PSF",
                "licenseConcluded": "Apache-2.0",
                "licenseDeclared": "Apache-2.0",
                "primaryPackagePurpose": "LIBRARY",
                "checksums": [{"algorithm": "SHA256", "checksumValue": "b" * 64}],
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/requests@2.31.0",
                    }
                ],
            },
            {
                "SPDXID": "SPDXRef-pkg-a",
                "name": "lodash",
                "versionInfo": "4.17.21",
                "supplier": "Organization: OpenJS",
                "licenseConcluded": "MIT",
                "licenseDeclared": "MIT",
                "checksums": [{"algorithm": "SHA256", "checksumValue": "a" * 64}],
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:npm/lodash@4.17.21",
                    }
                ],
            },
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-pkg-a",
            }
        ],
    }
    if extra_field:
        doc["customUnmappedField"] = "kept-explicitly"
    return doc


def _slsa_v1_stmt(sha: str = "a" * 64, builder_id: str = "https://github.com/actions/runner"):
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "artifact.tar.gz", "digest": {"sha256": sha}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {"buildType": "https://example.com/build/v1"},
            "runDetails": {"builder": {"id": builder_id}},
        },
    }


def test_spdx_22_and_23_normalize_deterministically_and_preserve_metadata():
    for ver, exp_num in (("SPDX-2.2", "2.2"), ("SPDX-2.3", "2.3")):
        res = parse_spdx_document(_spdx_doc(ver, extra_field=True))
        assert res.parsed_sbom.format == "SPDX"
        assert res.parsed_sbom.spec_version == exp_num
        # Deterministic sort: lodash before requests
        assert [c.name for c in res.parsed_sbom.components] == ["lodash", "requests"]
        assert res.parsed_sbom.components[0].purl == "pkg:npm/lodash@4.17.21"
        assert res.packages[0].license_concluded == "MIT"
        assert res.packages[0].checksums[0].algorithm == "SHA256"
        assert res.packages[0].supplier == "Organization: OpenJS"
        assert len(res.relationships) == 1
        assert "customUnmappedField" in res.unsupported_fields


def test_spdx_rejects_invalid_version_duplicates_and_dangling_refs():
    with pytest.raises(SpdxValidationError):
        parse_spdx_document("{bad json")
    with pytest.raises(SpdxValidationError):
        parse_spdx_document(_spdx_doc("SPDX-3.0"))

    dup = _spdx_doc()
    dup["packages"].append(dict(dup["packages"][0]))
    with pytest.raises(SpdxValidationError):
        parse_spdx_document(dup)

    dangling = _spdx_doc()
    dangling["relationships"][0]["relatedSpdxElement"] = "SPDXRef-MISSING"
    with pytest.raises(SpdxValidationError):
        parse_spdx_document(dangling)


def test_provenance_separates_all_six_properties_and_never_fakes_signature():
    sha = "a" * 64
    builder = "https://github.com/actions/runner"

    # Default empty trusted_builders -> untrusted_builder
    r_default = verify_provenance_statement(_slsa_v1_stmt(sha, builder), expected_artifact_sha256=sha)
    assert r_default.syntactic_valid is True
    assert r_default.semantic_valid is True
    assert r_default.digest_matched is True
    assert r_default.builder_trusted is False
    assert r_default.signature_verified is False
    assert r_default.overall_status == "untrusted_builder"

    # Explicit trusted builder -> still unsigned_unverified (never fakes signature_verified=True!)
    r_trusted = verify_provenance_statement(
        _slsa_v1_stmt(sha, builder),
        expected_artifact_sha256=sha,
        trusted_builders=[builder],
    )
    assert r_trusted.builder_trusted is True
    assert r_trusted.signature_verified is False
    assert r_trusted.overall_status == "unsigned_unverified"

    # Digest mismatch rejected
    r_bad_digest = verify_provenance_statement(
        _slsa_v1_stmt("b" * 64, builder),
        expected_artifact_sha256=sha,
        trusted_builders=[builder],
    )
    assert r_bad_digest.digest_matched is False
    assert r_bad_digest.overall_status == "digest_mismatch"

    # Unsupported predicate rejected
    bad = _slsa_v1_stmt(sha, builder)
    bad["predicateType"] = "https://example.com/unknown"
    r_bad = verify_provenance_statement(bad)
    assert r_bad.semantic_valid is False
    assert r_bad.overall_status == "invalid"


def test_dsse_ed25519_verification_positive_and_negative():
    sha = "a" * 64
    builder = "https://github.com/actions/runner"
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    keyid = "mp79-test-key-1"

    payload_bytes = json.dumps(_slsa_v1_stmt(sha, builder), sort_keys=True).encode("utf-8")
    pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, payload_bytes)
    sig_b64 = base64.b64encode(priv.sign(pae)).decode("ascii")
    env = {
        "payloadType": DSSE_IN_TOTO_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{"keyid": keyid, "sig": sig_b64}],
    }

    # 1. Valid signature + trusted key + trusted builder -> verified
    ok = verify_dsse_provenance_envelope(
        env,
        trusted_keys={keyid: pub},
        expected_artifact_sha256=sha,
        trusted_builders=[builder],
    )
    assert ok.signature_verified is True
    assert ok.signer_identity_verified is True
    assert ok.digest_matched is True
    assert ok.builder_trusted is True
    assert ok.overall_status == "verified"

    # 2. Default empty trusted_keys -> untrusted_signer
    no_trust = verify_dsse_provenance_envelope(env, expected_artifact_sha256=sha, trusted_builders=[builder])
    assert no_trust.signature_verified is False
    assert no_trust.overall_status == "untrusted_signer"

    # 3. Tampered payload -> signature_invalid (MUST NOT set signer_identity_verified=True!)
    tampered = dict(env)
    tampered_bytes = json.dumps(_slsa_v1_stmt("b" * 64, builder), sort_keys=True).encode("utf-8")
    tampered["payload"] = base64.b64encode(tampered_bytes).decode("ascii")
    bad_sig = verify_dsse_provenance_envelope(
        tampered,
        trusted_keys={keyid: pub},
        expected_artifact_sha256=sha,
        trusted_builders=[builder],
    )
    assert bad_sig.signer_identity_verified is False
    assert bad_sig.signature_verified is False
    assert bad_sig.overall_status == "signature_invalid"

    # 3b. Trusted key ID paired with corrupted/invalid signature -> signature_invalid, signer_identity_verified=False
    raw_sig = bytearray(base64.b64decode(sig_b64))
    raw_sig[0] ^= 0xFF
    corrupted_env = {
        "payloadType": DSSE_IN_TOTO_PAYLOAD_TYPE,
        "payload": env["payload"],
        "signatures": [{"keyid": keyid, "sig": base64.b64encode(bytes(raw_sig)).decode("ascii")}],
    }
    bad_corrupt = verify_dsse_provenance_envelope(
        corrupted_env,
        trusted_keys={keyid: pub},
        expected_artifact_sha256=sha,
        trusted_builders=[builder],
    )
    assert bad_corrupt.signer_identity_verified is False
    assert bad_corrupt.signature_verified is False
    assert bad_corrupt.overall_status == "signature_invalid"

    # 3c. Unknown/untrusted key ID -> untrusted_signer (never trusts embedded publicKey)
    unknown_env = {
        "payloadType": DSSE_IN_TOTO_PAYLOAD_TYPE,
        "payload": env["payload"],
        "signatures": [
            {
                "keyid": "attacker-embedded-key",
                "sig": sig_b64,
                "publicKey": base64.b64encode(pub.public_bytes_raw()).decode("ascii"),
            }
        ],
    }
    unk = verify_dsse_provenance_envelope(
        unknown_env,
        trusted_keys={keyid: pub},
        expected_artifact_sha256=sha,
        trusted_builders=[builder],
    )
    assert unk.signer_identity_verified is False
    assert unk.signature_verified is False
    assert unk.overall_status == "untrusted_signer"

    # 3d. Missing signatures -> invalid
    missing_sig = {
        "payloadType": DSSE_IN_TOTO_PAYLOAD_TYPE,
        "payload": env["payload"],
        "signatures": [],
    }
    ms = verify_dsse_provenance_envelope(
        missing_sig,
        trusted_keys={keyid: pub},
        expected_artifact_sha256=sha,
        trusted_builders=[builder],
    )
    assert ms.signer_identity_verified is False
    assert ms.signature_verified is False
    assert ms.overall_status == "invalid"

    # 3e. Incorrect payloadType -> invalid
    wrong_pt = dict(env, payloadType="application/json")
    wpt = verify_dsse_provenance_envelope(
        wrong_pt,
        trusted_keys={keyid: pub},
        expected_artifact_sha256=sha,
        trusted_builders=[builder],
    )
    assert wpt.signer_identity_verified is False
    assert wpt.signature_verified is False
    assert wpt.overall_status == "invalid"

    # 4. Valid signature, wrong expected digest -> digest_mismatch
    bad_dig = verify_dsse_provenance_envelope(
        env,
        trusted_keys={keyid: pub},
        expected_artifact_sha256="c" * 64,
        trusted_builders=[builder],
    )
    assert bad_dig.signature_verified is True
    assert bad_dig.digest_matched is False
    assert bad_dig.overall_status == "digest_mismatch"

    # 5. Valid signature, untrusted builder -> untrusted_builder
    bad_bld = verify_dsse_provenance_envelope(
        env,
        trusted_keys={keyid: pub},
        expected_artifact_sha256=sha,
        trusted_builders=[],
    )
    assert bad_bld.signature_verified is True
    assert bad_bld.builder_trusted is False
    assert bad_bld.overall_status == "untrusted_builder"


def test_dsse_input_size_limits_all_types_and_boundary(monkeypatch):
    """MP80-02: Enforce consistent 5 MiB serialized-byte limit for bytes, str, and dict before crypto."""
    import sbom_service.app.services.provenance_verifier as pv

    sha = "a" * 64
    builder = "https://github.com/actions/runner"
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    keyid = "mp81-size-key"
    payload_bytes = json.dumps(_slsa_v1_stmt(sha, builder), sort_keys=True).encode("utf-8")
    pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, payload_bytes)
    sig_b64 = base64.b64encode(priv.sign(pae)).decode("ascii")
    valid_dict = {
        "payloadType": DSSE_IN_TOTO_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{"keyid": keyid, "sig": sig_b64}],
    }
    valid_str = json.dumps(valid_dict)
    valid_bytes = valid_str.encode("utf-8")

    # Valid inputs below 5 MiB pass for dict, str, and bytes
    for inp in (valid_dict, valid_str, valid_bytes):
        r = verify_dsse_provenance_envelope(
            inp,
            trusted_keys={keyid: pub},
            expected_artifact_sha256=sha,
            trusted_builders=[builder],
        )
        assert r.overall_status == "verified"

    # Guard to prove oversized inputs are rejected BEFORE base64/Ed25519 crypto work
    real_b64decode = base64.b64decode
    crypto_called = []

    def tracking_b64decode(*args, **kwargs):
        crypto_called.append(True)
        return real_b64decode(*args, **kwargs)

    monkeypatch.setattr(pv.base64, "b64decode", tracking_b64decode)

    # Oversized bytes, str, dict (including nested dict)
    oversized_pad = "x" * (MAX_PROVENANCE_BYTES + 1)
    for bad_inp in (
        oversized_pad.encode("utf-8"),
        oversized_pad,
        {"payloadType": DSSE_IN_TOTO_PAYLOAD_TYPE, "nested": {"pad": oversized_pad}},
    ):
        crypto_called.clear()
        res = verify_dsse_provenance_envelope(bad_inp, trusted_keys={keyid: pub})
        assert res.overall_status == "invalid"
        assert res.signature_verified is False
        assert res.signer_identity_verified is False
        assert crypto_called == []

    # Exact boundary: dict serialized to exactly MAX_PROVENANCE_BYTES passes size check; +1 byte fails
    base_dict = {"nested": {"pad": ""}}
    overhead = len(json.dumps(base_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    exact_dict = {"nested": {"pad": "a" * (MAX_PROVENANCE_BYTES - overhead)}}
    exact_len = len(json.dumps(exact_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    assert exact_len == MAX_PROVENANCE_BYTES
    res_exact = verify_dsse_provenance_envelope(exact_dict, trusted_keys={keyid: pub})
    # Passes size check (fails later on unsupported payloadType)
    assert any("payloadType" in e for e in res_exact.errors)

    over_by_one = {"nested": {"pad": "a" * (MAX_PROVENANCE_BYTES - overhead + 1)}}
    res_over = verify_dsse_provenance_envelope(over_by_one, trusted_keys={keyid: pub})
    assert res_over.overall_status == "invalid"
    assert any("5 MiB" in e for e in res_over.errors)

    # Non-serializable dict content & NaN fail closed
    for unserializable in (
        {"bad": {1, 2, 3}},
        {"bad": b"raw-bytes"},
        {"bad": float("nan")},
    ):
        res_ns = verify_dsse_provenance_envelope(unserializable, trusted_keys={keyid: pub})
        assert res_ns.overall_status == "invalid"
        assert res_ns.signature_verified is False
        assert res_ns.signer_identity_verified is False
        assert any("serialized" in e for e in res_ns.errors)
