"""
Strict, fail-closed SPDX 2.2 / 2.3 JSON Parser & Deterministic Normalizer (Phase 5 WS5).

Normalizes SPDX packages into the existing immutable ParsedSBOM / ParsedComponent
model while separately preserving document identity, checksums, licenses, supplier,
relationships, and explicitly listing any unsupported SPDX fields (never silently
discarding metadata).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from sbom_service.app.schemas.parsed_sbom import ParsedComponent, ParsedSBOM

MAX_SPDX_DOCUMENT_BYTES = 10 * 1024 * 1024  # 10 MiB
SUPPORTED_SPDX_VERSIONS = frozenset({"SPDX-2.2", "SPDX-2.3"})
_KNOWN_TOP_FIELDS = frozenset({
    "spdxVersion",
    "SPDXID",
    "name",
    "documentNamespace",
    "dataLicense",
    "creationInfo",
    "packages",
    "relationships",
    "documentDescribes",
})
_KNOWN_PACKAGE_FIELDS = frozenset({
    "SPDXID",
    "name",
    "versionInfo",
    "primaryPackagePurpose",
    "supplier",
    "licenseConcluded",
    "licenseDeclared",
    "checksums",
    "externalRefs",
    "downloadLocation",
    "filesAnalyzed",
})
_VALID_CHECKSUM_ALGS = frozenset({
    "SHA256",
    "SHA384",
    "SHA512",
    "SHA1",
    "MD5",
    "BLAKE2B-256",
    "BLAKE3",
})


class SpdxValidationError(ValueError):
    """Raised when an SPDX document is malformed, unsupported, duplicate, or ambiguous."""


@dataclass(frozen=True)
class SpdxChecksum:
    algorithm: str
    value: str


@dataclass(frozen=True)
class SpdxPackageMetadata:
    spdx_id: str
    name: str
    version: str | None
    purl: str | None
    purpose: str | None
    supplier: str | None
    license_concluded: str | None
    license_declared: str | None
    checksums: tuple[SpdxChecksum, ...]


@dataclass(frozen=True)
class SpdxRelationship:
    spdx_element_id: str
    relationship_type: str
    related_spdx_element: str


@dataclass(frozen=True)
class SpdxParseResult:
    parsed_sbom: ParsedSBOM
    spdx_version: str
    document_spdx_id: str
    document_name: str
    document_namespace: str | None
    source_document_sha256: str
    packages: tuple[SpdxPackageMetadata, ...]
    relationships: tuple[SpdxRelationship, ...]
    unsupported_fields: tuple[str, ...]


def _require_str(value: Any, field: str, max_len: int = 512) -> str:
    if not isinstance(value, str):
        raise SpdxValidationError(f"Field '{field}' must be a non-empty string")
    cleaned = value.strip()
    if not cleaned:
        raise SpdxValidationError(f"Field '{field}' must not be blank")
    if len(cleaned) > max_len:
        raise SpdxValidationError(f"Field '{field}' exceeds max length {max_len}")
    return cleaned


def _canonical_sha256(doc: dict[str, Any]) -> str:
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _extract_purl(external_refs: Any) -> str | None:
    if not isinstance(external_refs, list):
        return None
    purls: list[str] = []
    for ref in external_refs:
        if not isinstance(ref, dict):
            continue
        if (
            ref.get("referenceCategory") == "PACKAGE-MANAGER"
            and ref.get("referenceType") == "purl"
            and isinstance(ref.get("referenceLocator"), str)
        ):
            loc = ref["referenceLocator"].strip()
            if loc:
                purls.append(loc)
    if not purls:
        return None
    unique = sorted(set(purls))
    if len(unique) > 1:
        raise SpdxValidationError(f"Ambiguous multiple PURLs on package: {unique}")
    return unique[0]


def _extract_checksums(raw_checksums: Any, spdx_id: str) -> tuple[SpdxChecksum, ...]:
    if raw_checksums is None:
        return ()
    if not isinstance(raw_checksums, list):
        raise SpdxValidationError(f"Package '{spdx_id}' checksums must be a list")
    out: list[SpdxChecksum] = []
    for idx, entry in enumerate(raw_checksums):
        if not isinstance(entry, dict):
            raise SpdxValidationError(f"Package '{spdx_id}' checksums[{idx}] must be an object")
        alg = _require_str(entry.get("algorithm"), f"{spdx_id}.checksums[{idx}].algorithm", 32).upper()
        if alg not in _VALID_CHECKSUM_ALGS:
            raise SpdxValidationError(f"Unsupported checksum algorithm {alg!r} on '{spdx_id}'")
        val = _require_str(entry.get("checksumValue"), f"{spdx_id}.checksums[{idx}].checksumValue", 256).lower()
        out.append(SpdxChecksum(algorithm=alg, value=val))
    return tuple(sorted(out, key=lambda c: (c.algorithm, c.value)))


def parse_spdx_document(document: dict[str, Any] | str | bytes) -> SpdxParseResult:
    """Parse and strictly validate an SPDX 2.2 or 2.3 JSON document."""
    if isinstance(document, (bytes, bytearray)):
        if len(document) > MAX_SPDX_DOCUMENT_BYTES:
            raise SpdxValidationError("SPDX document exceeds 10 MiB limit")
        try:
            doc = json.loads(document.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SpdxValidationError(f"Malformed SPDX JSON: {exc}") from exc
    elif isinstance(document, str):
        if len(document.encode("utf-8")) > MAX_SPDX_DOCUMENT_BYTES:
            raise SpdxValidationError("SPDX document exceeds 10 MiB limit")
        try:
            doc = json.loads(document)
        except json.JSONDecodeError as exc:
            raise SpdxValidationError(f"Malformed SPDX JSON: {exc}") from exc
    elif isinstance(document, dict):
        doc = document
        if len(json.dumps(doc, ensure_ascii=False).encode("utf-8")) > MAX_SPDX_DOCUMENT_BYTES:
            raise SpdxValidationError("SPDX document exceeds 10 MiB limit")
    else:
        raise SpdxValidationError(f"Unsupported SPDX input type: {type(document).__name__}")

    if not isinstance(doc, dict):
        raise SpdxValidationError("SPDX document root must be a JSON object")

    spdx_version = _require_str(doc.get("spdxVersion"), "spdxVersion", 32)
    if spdx_version not in SUPPORTED_SPDX_VERSIONS:
        raise SpdxValidationError(
            f"Unsupported SPDX version: {spdx_version!r}. Supported: {sorted(SUPPORTED_SPDX_VERSIONS)}"
        )

    doc_spdx_id = _require_str(doc.get("SPDXID"), "SPDXID", 255)
    doc_name = _require_str(doc.get("name"), "name", 512)
    doc_ns_raw = doc.get("documentNamespace")
    doc_ns = doc_ns_raw.strip() if isinstance(doc_ns_raw, str) and doc_ns_raw.strip() else None

    raw_packages = doc.get("packages")
    if not isinstance(raw_packages, list) or not raw_packages:
        raise SpdxValidationError("SPDX document must contain a non-empty 'packages' array")

    unsupported: set[str] = {k for k in doc.keys() if k not in _KNOWN_TOP_FIELDS}
    seen_ids: set[str] = {doc_spdx_id}
    packages: list[SpdxPackageMetadata] = []
    components: list[ParsedComponent] = []

    for idx, pkg in enumerate(raw_packages):
        if not isinstance(pkg, dict):
            raise SpdxValidationError(f"packages[{idx}] must be an object")
        for k in pkg.keys():
            if k not in _KNOWN_PACKAGE_FIELDS:
                unsupported.add(f"packages[].{k}")
        spdx_id = _require_str(pkg.get("SPDXID"), f"packages[{idx}].SPDXID", 255)
        if spdx_id in seen_ids:
            raise SpdxValidationError(f"Duplicate SPDXID detected: {spdx_id!r}")
        seen_ids.add(spdx_id)

        name = _require_str(pkg.get("name"), f"packages[{idx}].name", 512)
        ver_raw = pkg.get("versionInfo")
        version = str(ver_raw).strip() if isinstance(ver_raw, str) and ver_raw.strip() else None
        purpose_raw = pkg.get("primaryPackagePurpose")
        purpose = str(purpose_raw).strip() if isinstance(purpose_raw, str) and purpose_raw.strip() else None
        supplier_raw = pkg.get("supplier")
        supplier = str(supplier_raw).strip() if isinstance(supplier_raw, str) and supplier_raw.strip() else None
        lic_c_raw = pkg.get("licenseConcluded")
        lic_c = str(lic_c_raw).strip() if isinstance(lic_c_raw, str) and lic_c_raw.strip() else None
        lic_d_raw = pkg.get("licenseDeclared")
        lic_d = str(lic_d_raw).strip() if isinstance(lic_d_raw, str) and lic_d_raw.strip() else None
        purl = _extract_purl(pkg.get("externalRefs"))
        checksums = _extract_checksums(pkg.get("checksums"), spdx_id)

        packages.append(
            SpdxPackageMetadata(
                spdx_id=spdx_id,
                name=name,
                version=version,
                purl=purl,
                purpose=purpose,
                supplier=supplier,
                license_concluded=lic_c,
                license_declared=lic_d,
                checksums=checksums,
            )
        )
        components.append(
            ParsedComponent(
                name=name,
                version=version,
                purl=purl,
                type=purpose.lower() if purpose else "library",
            )
        )

    # Validate relationships (every reference must point to a known SPDXID or special NONE/NOASSERTION)
    special_refs = {"NONE", "NOASSERTION"}
    relationships: list[SpdxRelationship] = []
    raw_rels = doc.get("relationships")
    if raw_rels is not None:
        if not isinstance(raw_rels, list):
            raise SpdxValidationError("SPDX 'relationships' must be an array")
        for r_idx, rel in enumerate(raw_rels):
            if not isinstance(rel, dict):
                raise SpdxValidationError(f"relationships[{r_idx}] must be an object")
            src = _require_str(rel.get("spdxElementId"), f"relationships[{r_idx}].spdxElementId", 255)
            rtype = _require_str(rel.get("relationshipType"), f"relationships[{r_idx}].relationshipType", 64)
            dst = _require_str(rel.get("relatedSpdxElement"), f"relationships[{r_idx}].relatedSpdxElement", 255)
            if src not in seen_ids and src not in special_refs:
                raise SpdxValidationError(f"Relationship source references unknown SPDXID: {src!r}")
            if dst not in seen_ids and dst not in special_refs:
                raise SpdxValidationError(f"Relationship target references unknown SPDXID: {dst!r}")
            relationships.append(
                SpdxRelationship(spdx_element_id=src, relationship_type=rtype, related_spdx_element=dst)
            )

    # Deterministic sorting
    packages_sorted = tuple(sorted(packages, key=lambda p: (p.name, p.version or "", p.purl or "", p.spdx_id)))
    components_sorted = sorted(components, key=lambda c: (c.name, c.version or "", c.purl or ""))
    rels_sorted = tuple(
        sorted(relationships, key=lambda r: (r.spdx_element_id, r.relationship_type, r.related_spdx_element))
    )

    spec_num = spdx_version.split("-", 1)[1]
    parsed_sbom = ParsedSBOM(
        format="SPDX",
        spec_version=spec_num,
        components=components_sorted,
    )
    return SpdxParseResult(
        parsed_sbom=parsed_sbom,
        spdx_version=spdx_version,
        document_spdx_id=doc_spdx_id,
        document_name=doc_name,
        document_namespace=doc_ns,
        source_document_sha256=_canonical_sha256(doc),
        packages=packages_sorted,
        relationships=rels_sorted,
        unsupported_fields=tuple(sorted(unsupported)),
    )
