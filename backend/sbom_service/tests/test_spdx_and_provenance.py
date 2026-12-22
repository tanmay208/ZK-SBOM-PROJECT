"""Phase 5 WS5 (MP74): SPDX 2.2/2.3 parser & SLSA/in-toto provenance verifier tests."""
from __future__ import annotations

import pytest

from sbom_service.app.services.provenance_verifier import verify_provenance_statement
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
