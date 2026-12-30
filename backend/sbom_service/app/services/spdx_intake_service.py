"""
Additive SPDX 2.2 / 2.3 HTTP Intake & Metadata Persistence Service (MFAP-01-ENV-07).

Reuses the existing:
  - ``parse_spdx_document`` (strict SPDX 2.2/2.3 parser & normalizer)
  - ``SBOMCanonicalizer`` / ``ComponentIdentityResolver`` / Poseidon Merkle root
  - ``SBOMRepository`` (application/upload ownership & persistence)

Preserves CycloneDX intake and SBOM_ROOT cryptographic semantics completely
unchanged. SPDX document, package, relationship, and unsupported-field metadata
is persisted separately for audit/compliance and is NOT claimed to be bound into
the ZKP circuit public inputs.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from sqlalchemy.orm import Session

from sbom_service.app.models.sbom_models import (
    Application,
    Component,
    SBOMUpload,
    SpdxDocumentMetadata,
    SpdxPackageMetadata as SpdxPackageMetadataModel,
    SpdxRelationship as SpdxRelationshipModel,
)
from sbom_service.app.repositories.sbom_repository import SBOMRepository
from sbom_service.app.services.canonicalization import CanonicalSBOM, SBOMCanonicalizer
from sbom_service.app.services.identity import ComponentIdentityResolver, ResolvedSBOM
from sbom_service.app.services.spdx_parser import (
    MAX_SPDX_DOCUMENT_BYTES,
    SpdxParseResult,
    SpdxValidationError,
    parse_spdx_document,
)
from shared.crypto.component_hash import hash_component
from shared.crypto.merkle import MAX_COMPONENTS, compute_merkle_root
from shared.exceptions import ServiceError, ValidationError

logger = logging.getLogger(__name__)

MAX_SPDX_UNSUPPORTED_FIELDS = 500
MAX_SPDX_CHECKSUMS_PER_PACKAGE = 32
MAX_SPDX_RELATIONSHIPS = 10_000


def _validate_spdx_bounds(parsed: SpdxParseResult) -> None:
    if len(parsed.unsupported_fields) > MAX_SPDX_UNSUPPORTED_FIELDS:
        raise ValidationError(
            f"SPDX unsupported_fields count exceeds maximum ({MAX_SPDX_UNSUPPORTED_FIELDS})"
        )
    if len(parsed.relationships) > MAX_SPDX_RELATIONSHIPS:
        raise ValidationError(
            f"SPDX relationship count exceeds maximum ({MAX_SPDX_RELATIONSHIPS})"
        )
    for pkg in parsed.packages:
        if len(pkg.checksums) > MAX_SPDX_CHECKSUMS_PER_PACKAGE:
            raise ValidationError(
                f"SPDX package checksum count exceeds maximum ({MAX_SPDX_CHECKSUMS_PER_PACKAGE})"
            )


def _match_packages_to_components(
    parsed: SpdxParseResult,
    persisted_components: list[Component],
) -> list[tuple[Any, Component]]:
    """Deterministically bind each SPDX package metadata entry to its persisted Component.

    Uses exact ``(name, version, purl)`` buckets sorted by SPDX ID and component
    position, refusing any count mismatch so metadata can never attach to the
    wrong component record.
    """
    pkg_buckets: dict[tuple[str, str | None, str | None], list[Any]] = {}
    for pkg in parsed.packages:
        key = (pkg.name, pkg.version, pkg.purl)
        pkg_buckets.setdefault(key, []).append(pkg)

    comp_buckets: dict[tuple[str, str | None, str | None], list[Component]] = {}
    for comp in sorted(persisted_components, key=lambda c: (c.position if c.position is not None else 0, str(c.id))):
        key = (comp.name, comp.version, comp.purl)
        comp_buckets.setdefault(key, []).append(comp)

    if set(pkg_buckets.keys()) != set(comp_buckets.keys()):
        raise ValidationError("SPDX package identity mapping mismatch")

    pairs: list[tuple[Any, Component]] = []
    for key, pkgs in pkg_buckets.items():
        comps = comp_buckets[key]
        if len(pkgs) != len(comps):
            raise ValidationError("SPDX package count mismatch during metadata binding")
        if len(pkgs) > 1:
            raise ValidationError(
                "Duplicate logical SPDX packages with identical (name, version, purl) are ambiguous"
            )
        pairs.append((pkgs[0], comps[0]))
    return pairs


def _check_json_depth(raw_text: str, max_depth: int = 32) -> None:
    """Bounded nesting-depth check preventing pathological JSON recursion."""
    depth = 0
    in_str = False
    escaped = False
    for ch in raw_text:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_str:
            escaped = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if in_str:
            continue
        if ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValidationError(f"SPDX document nesting depth exceeds maximum ({max_depth})")
        elif ch in "}]":
            depth -= 1


class SpdxIntakeService:
    """Orchestrates atomic SPDX 2.2 / 2.3 HTTP intake and complete metadata persistence."""

    def __init__(self, session: Session) -> None:
        self._session = session
        self._repo = SBOMRepository(session)
        self._canonicalizer = SBOMCanonicalizer()
        self._identity_resolver = ComponentIdentityResolver()

    def ingest_spdx(
        self,
        *,
        application_name: str,
        vendor: str,
        filename: str | None,
        content: str,
        user_id: uuid.UUID,
    ) -> tuple[SBOMUpload, SpdxDocumentMetadata]:
        """Validate, persist, commit, and store full SPDX metadata atomically."""
        try:
            if not content or not content.strip():
                raise ValidationError("SPDX content must not be empty")
            if len(content.encode("utf-8")) > MAX_SPDX_DOCUMENT_BYTES:
                raise ValidationError("SPDX document exceeds 10 MiB limit")
            _check_json_depth(content, max_depth=32)

            try:
                parsed: SpdxParseResult = parse_spdx_document(content)
            except SpdxValidationError as exc:
                raise ValidationError(str(exc)) from exc

            _validate_spdx_bounds(parsed)

            # Enforce field lengths matching sbom.components column limits
            for comp in parsed.parsed_sbom.components:
                if len(comp.name) > 512:
                    raise ValidationError("Component name exceeds maximum length (512)")
                if comp.version and len(comp.version) > 128:
                    raise ValidationError("Component version exceeds maximum length (128)")
                if comp.purl and len(comp.purl) > 1024:
                    raise ValidationError("Component PURL exceeds maximum length (1024)")

            canonical_sbom: CanonicalSBOM = self._canonicalizer.canonicalize(parsed.parsed_sbom)
            resolved_sbom: ResolvedSBOM = self._identity_resolver.resolve(canonical_sbom)
            component_count = resolved_sbom.component_count
            if component_count == 0:
                raise ValidationError("SPDX document must contain at least one package")
            if component_count > MAX_COMPONENTS:
                raise ValidationError(
                    f"Component count ({component_count}) exceeds maximum tree capacity ({MAX_COMPONENTS})"
                )

            component_hashes = [
                hash_component(rc.canonical.canonical_json) for rc in resolved_sbom.components
            ]
            sbom_root_hex = f"0x{compute_merkle_root(component_hashes):064x}"

            application: Application = self._repo.get_or_create_application(
                name=application_name,
                vendor=vendor,
                user_id=user_id,
            )
            upload: SBOMUpload = self._repo.create_upload(
                application=application,
                filename=filename,
                format="SPDX",
                raw_content=content,
                user_id=user_id,
            )
            upload.spec_version = parsed.parsed_sbom.spec_version
            upload.sbom_root = sbom_root_hex
            upload.component_count = component_count
            upload.status = "committed"

            persisted_components: list[Component] = []
            for rc, ch in zip(resolved_sbom.components, component_hashes):
                comp_record = Component(
                    sbom_upload_id=upload.id,
                    name=rc.canonical.parsed.name,
                    version=rc.canonical.parsed.version,
                    purl=rc.canonical.parsed.purl,
                    purl_canonical=rc.canonical.purl_canonical,
                    component_hash=f"0x{ch:064x}",
                    position=rc.canonical.position,
                )
                self._session.add(comp_record)
                persisted_components.append(comp_record)

            self._session.flush()

            # Match and validate metadata bindings BEFORE inserting metadata rows
            pkg_comp_pairs = _match_packages_to_components(parsed, persisted_components)

            doc_meta = SpdxDocumentMetadata(
                sbom_upload_id=upload.id,
                spdx_version=parsed.spdx_version,
                document_spdx_id=parsed.document_spdx_id,
                document_name=parsed.document_name,
                document_namespace=parsed.document_namespace,
                source_document_sha256=parsed.source_document_sha256,
                unsupported_fields=list(parsed.unsupported_fields),
            )
            pkg_meta_rows = [
                SpdxPackageMetadataModel(
                    component_id=comp.id,
                    sbom_upload_id=upload.id,
                    spdx_id=pkg.spdx_id,
                    purpose=pkg.purpose,
                    supplier=pkg.supplier,
                    license_concluded=pkg.license_concluded,
                    license_declared=pkg.license_declared,
                    checksums=[{"algorithm": c.algorithm, "value": c.value} for c in pkg.checksums],
                )
                for pkg, comp in pkg_comp_pairs
            ]
            rel_rows = [
                SpdxRelationshipModel(
                    sbom_upload_id=upload.id,
                    position=idx,
                    spdx_element_id=rel.spdx_element_id,
                    relationship_type=rel.relationship_type,
                    related_spdx_element=rel.related_spdx_element,
                )
                for idx, rel in enumerate(parsed.relationships)
            ]

            self._repo.create_spdx_metadata(
                doc_meta=doc_meta,
                package_meta_rows=pkg_meta_rows,
                relationship_rows=rel_rows,
            )

            self._session.commit()
            logger.info(
                "spdx_ingest: committed (upload_id=%s, version=%s, packages=%d, relationships=%d)",
                str(upload.id),
                parsed.spdx_version,
                len(pkg_meta_rows),
                len(rel_rows),
            )
            return upload, doc_meta

        except (ValidationError, ServiceError):
            self._session.rollback()
            raise
        except Exception as exc:
            self._session.rollback()
            logger.error("spdx_ingest: unexpected error (%s)", type(exc).__name__)
            raise ServiceError(
                "SPDX intake failed due to an internal error",
                status_code=500,
                error_code="INTERNAL_ERROR",
            ) from exc
