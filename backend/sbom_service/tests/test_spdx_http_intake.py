"""
Comprehensive unit, API, persistence, and security tests for additive SPDX 2.2/2.3
HTTP intake (MFAP-01-ENV-07, Migration 029).
"""

from __future__ import annotations

import json
import uuid
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from sbom_service.app.main import app
from sbom_service.app.models.sbom_models import (
    Application,
    Component,
    SBOMUpload,
    SpdxDocumentMetadata,
    SpdxPackageMetadata,
    SpdxRelationship,
)
from sbom_service.app.services.spdx_intake_service import (
    MAX_SPDX_RELATIONSHIPS,
    SpdxIntakeService,
    _check_json_depth,
    _validate_spdx_bounds,
)
from sbom_service.app.services.spdx_parser import parse_spdx_document
from shared.auth import get_current_user
from shared.database import Base, get_session
from shared.exceptions import ValidationError
from shared.models.user import User
from shared.security import sbom_upload_rate_limiter


def _spdx_doc(version: str = "SPDX-2.3", *, extra_top: dict | None = None, packages: list | None = None, relationships: list | None = None) -> dict:
    doc = {
        "spdxVersion": version,
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "acme-sbom",
        "documentNamespace": "https://example.org/spdx/acme-1",
        "creationInfo": {"created": "2026-12-26T00:00:00Z", "creators": ["Tool: test"]},
        "packages": packages
        if packages is not None
        else [
            {
                "SPDXID": "SPDXRef-pkg-requests",
                "name": "requests",
                "versionInfo": "2.32.3",
                "primaryPackagePurpose": "LIBRARY",
                "supplier": "Organization: PSF",
                "licenseConcluded": "Apache-2.0",
                "licenseDeclared": "Apache-2.0",
                "checksums": [
                    {"algorithm": "SHA256", "checksumValue": "a" * 64},
                ],
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/requests@2.32.3",
                    }
                ],
                "customPackageNote": "kept-as-unsupported",
            },
            {
                "SPDXID": "SPDXRef-pkg-urllib3",
                "name": "urllib3",
                "versionInfo": "2.8.0",
                "primaryPackagePurpose": "LIBRARY",
                "licenseConcluded": "MIT",
                "licenseDeclared": "MIT",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/urllib3@2.8.0",
                    }
                ],
            },
        ],
        "relationships": relationships
        if relationships is not None
        else [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-pkg-requests",
            },
            {
                "spdxElementId": "SPDXRef-pkg-requests",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-pkg-urllib3",
            },
        ],
    }
    if extra_top:
        doc.update(extra_top)
    return doc


@pytest.fixture()
def spdx_sqlite_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        execution_options={
            "schema_translate_map": {
                "sbom": None,
                "public": None,
                "vulnerability": None,
                "policy": None,
                "zkp": None,
                "verification": None,
            }
        },
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    tables = [
        User.__table__,
        Application.__table__,
        SBOMUpload.__table__,
        Component.__table__,
        SpdxDocumentMetadata.__table__,
        SpdxPackageMetadata.__table__,
        SpdxRelationship.__table__,
    ]
    Base.metadata.create_all(engine, tables=tables)
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    session = SessionLocal()
    vendor = User(id=uuid.uuid4(), username="vendor_a", hashed_password="x", role="vendor", is_active=True)
    vendor_b = User(id=uuid.uuid4(), username="vendor_b", hashed_password="x", role="vendor", is_active=True)
    buyer = User(id=uuid.uuid4(), username="buyer_a", hashed_password="x", role="buyer", is_active=True)
    admin = User(id=uuid.uuid4(), username="admin_a", hashed_password="x", role="admin", is_active=True)
    session.add_all([vendor, vendor_b, buyer, admin])
    session.commit()
    try:
        yield session, {"vendor": vendor, "vendor_b": vendor_b, "buyer": buyer, "admin": admin}
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def spdx_client(spdx_sqlite_db):
    session, users = spdx_sqlite_db
    active = {"user": users["vendor"]}

    def _override_session():
        yield session

    def _override_user():
        return active["user"]

    app.dependency_overrides[get_session] = _override_session
    app.dependency_overrides[get_current_user] = _override_user
    sbom_upload_rate_limiter._history.clear()
    try:
        with TestClient(app) as client:
            yield client, session, users, active
    finally:
        app.dependency_overrides.clear()


class TestSpdxHttpIntakeAndPersistence:
    @pytest.mark.parametrize("version", ["SPDX-2.2", "SPDX-2.3"])
    def test_upload_spdx_json_roundtrip_full_metadata(self, spdx_client, version):
        client, session, users, active = spdx_client
        active["user"] = users["vendor"]
        doc = _spdx_doc(version, extra_top={"customTopField": "retained-flag"})

        resp = client.post(
            "/api/v1/sbom/upload/spdx",
            json={
                "application_name": f"App-{version}",
                "vendor": "Acme",
                "filename": "acme.spdx.json",
                "content": json.dumps(doc),
            },
        )
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["format"] == "SPDX"
        assert body["status"] == "committed"
        assert body["component_count"] == 2
        assert body["sbom_root"].startswith("0x")
        assert "raw_content" not in body
        upload_id = body["upload_id"]

        # Readback full metadata as owner
        meta_resp = client.get(f"/api/v1/sbom/{upload_id}/spdx")
        assert meta_resp.status_code == 200, meta_resp.text
        meta = meta_resp.json()
        assert meta["spdx_version"] == version
        assert meta["document_spdx_id"] == "SPDXRef-DOCUMENT"
        assert meta["document_name"] == "acme-sbom"
        assert meta["document_namespace"] == "https://example.org/spdx/acme-1"
        assert len(meta["source_document_sha256"]) == 64
        assert "customTopField" in meta["unsupported_fields"]
        assert "packages[].customPackageNote" in meta["unsupported_fields"]
        assert len(meta["packages"]) == 2
        req_pkg = next(p for p in meta["packages"] if p["spdx_id"] == "SPDXRef-pkg-requests")
        assert req_pkg["supplier"] == "Organization: PSF"
        assert req_pkg["license_concluded"] == "Apache-2.0"
        assert req_pkg["license_declared"] == "Apache-2.0"
        assert req_pkg["purpose"] == "LIBRARY"
        assert req_pkg["checksums"] == [{"algorithm": "SHA256", "value": "a" * 64}]
        assert len(meta["relationships"]) == 2
        assert meta["relationships"][0]["position"] == 0
        assert meta["relationships"][0]["relationship_type"] == "DESCRIBES"
        assert meta["relationships"][1]["position"] == 1
        assert meta["relationships"][1]["relationship_type"] == "DEPENDS_ON"

        # Admin can read metadata; another vendor CANNOT
        active["user"] = users["admin"]
        assert client.get(f"/api/v1/sbom/{upload_id}/spdx").status_code == 200
        active["user"] = users["vendor_b"]
        assert client.get(f"/api/v1/sbom/{upload_id}/spdx").status_code == 404

    def test_upload_spdx_multipart_form_data(self, spdx_client):
        client, _, users, active = spdx_client
        active["user"] = users["vendor"]
        raw = json.dumps(_spdx_doc("SPDX-2.3")).encode("utf-8")
        resp = client.post(
            "/api/v1/sbom/upload/spdx",
            data={"application_name": "MpApp", "vendor": "Acme", "filename": "sbom.spdx.json"},
            files={"content": ("sbom.spdx.json", raw, "application/json")},
        )
        assert resp.status_code == 201
        assert resp.json()["format"] == "SPDX"

    def test_rbac_and_unauthenticated_rejected(self, spdx_sqlite_db):
        session, users = spdx_sqlite_db
        app.dependency_overrides[get_session] = lambda: (yield session)
        try:
            with TestClient(app) as client:
                r = client.post("/api/v1/sbom/upload/spdx", json={"application_name": "A", "vendor": "V", "content": "{}"})
                assert r.status_code == 401
        finally:
            app.dependency_overrides.clear()

        app.dependency_overrides[get_session] = lambda: (yield session)
        app.dependency_overrides[get_current_user] = lambda: users["buyer"]
        try:
            with TestClient(app) as client:
                r = client.post("/api/v1/sbom/upload/spdx", json={"application_name": "A", "vendor": "V", "content": json.dumps(_spdx_doc())})
                assert r.status_code == 403
        finally:
            app.dependency_overrides.clear()

    def test_invalid_inputs_and_media_type(self, spdx_client):
        client, _, users, active = spdx_client
        active["user"] = users["vendor"]

        # 415 unsupported media type
        assert client.post("/api/v1/sbom/upload/spdx", content="hello", headers={"content-type": "text/plain"}).status_code == 415

        # 422 invalid JSON envelope
        assert client.post("/api/v1/sbom/upload/spdx", content="{bad", headers={"content-type": "application/json"}).status_code == 422

        # 422 unsupported SPDX version
        bad_ver = _spdx_doc("SPDX-2.1")
        r = client.post("/api/v1/sbom/upload/spdx", json={"application_name": "A", "vendor": "V", "content": json.dumps(bad_ver)})
        assert r.status_code == 422

        # 422 invalid relationship ref
        bad_rel = _spdx_doc(relationships=[{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-NOPE"}])
        assert client.post("/api/v1/sbom/upload/spdx", json={"application_name": "A", "vendor": "V", "content": json.dumps(bad_rel)}).status_code == 422

        # 422 duplicate SPDXID
        dup_id = _spdx_doc(packages=[{"SPDXID": "SPDXRef-X", "name": "a"}, {"SPDXID": "SPDXRef-X", "name": "b"}])
        assert client.post("/api/v1/sbom/upload/spdx", json={"application_name": "A", "vendor": "V", "content": json.dumps(dup_id)}).status_code == 422

        # 422 ambiguous duplicate logical packages
        dup_logical = _spdx_doc(packages=[
            {"SPDXID": "SPDXRef-1", "name": "lodash", "versionInfo": "4.17.21"},
            {"SPDXID": "SPDXRef-2", "name": "lodash", "versionInfo": "4.17.21"},
        ], relationships=[])
        assert client.post("/api/v1/sbom/upload/spdx", json={"application_name": "A", "vendor": "V", "content": json.dumps(dup_logical)}).status_code == 422

    def test_atomic_rollback_on_metadata_failure(self, spdx_sqlite_db):
        session, users = spdx_sqlite_db
        svc = SpdxIntakeService(session)
        with patch.object(svc._repo, "create_spdx_metadata", side_effect=RuntimeError("boom")):
            with pytest.raises(Exception):
                svc.ingest_spdx(
                    application_name="RbApp",
                    vendor="Acme",
                    filename="rb.spdx.json",
                    content=json.dumps(_spdx_doc()),
                    user_id=users["vendor"].id,
                )
        assert session.query(SBOMUpload).count() == 0
        assert session.query(Component).count() == 0
        assert session.query(SpdxDocumentMetadata).count() == 0
        assert session.query(SpdxPackageMetadata).count() == 0
        assert session.query(SpdxRelationship).count() == 0

    def test_security_depth_and_relationship_bounds(self):
        nested = "{" * 40 + "}" * 40
        with pytest.raises(ValidationError, match="nesting depth"):
            _check_json_depth(nested, max_depth=32)

        parsed = parse_spdx_document(_spdx_doc())
        class _FakeParsed:
            unsupported_fields = ()
            packages = ()
            relationships = tuple(range(MAX_SPDX_RELATIONSHIPS + 1))
        with pytest.raises(ValidationError, match="relationship count"):
            _validate_spdx_bounds(_FakeParsed())  # type: ignore[arg-type]
        assert parsed.spdx_version == "SPDX-2.3"

    def test_sql_injection_string_safely_persisted(self, spdx_client):
        client, _, users, active = spdx_client
        active["user"] = users["vendor"]
        inj = "'; DROP TABLE sbom.spdx_relationships; --"
        doc = _spdx_doc(extra_top={}, packages=[{
            "SPDXID": "SPDXRef-inj",
            "name": "safe-pkg",
            "versionInfo": "1.0.0",
            "supplier": inj,
            "licenseConcluded": inj,
        }], relationships=[])
        resp = client.post("/api/v1/sbom/upload/spdx", json={"application_name": "InjApp", "vendor": "Acme", "content": json.dumps(doc)})
        assert resp.status_code == 201
        uid = resp.json()["upload_id"]
        meta = client.get(f"/api/v1/sbom/{uid}/spdx").json()
        assert meta["packages"][0]["supplier"] == inj
        assert meta["packages"][0]["license_concluded"] == inj

    def test_cyclonedx_upload_unchanged(self, spdx_client):
        client, _, users, active = spdx_client
        active["user"] = users["vendor"]
        cdx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"type": "library", "name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3"}
            ],
        }
        r = client.post("/api/v1/sbom/upload", json={"application_name": "CdxApp", "vendor": "Acme", "format": "CycloneDX", "content": json.dumps(cdx)})
        assert r.status_code == 201
        assert r.json()["format"] == "CycloneDX"
        # GET /spdx on a CycloneDX upload returns 404
        assert client.get(f"/api/v1/sbom/{r.json()['upload_id']}/spdx").status_code == 404
