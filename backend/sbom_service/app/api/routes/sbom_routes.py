"""
SBOM Service API routes — Stage 3.2: Intake.

SERVICE_CONTRACTS.md §1:
  Endpoint prefix: /api/v1/sbom

SECURITY_BOUNDARY.md §1, §4:
  Route handlers MUST NOT return raw_content, PURLs, component hashes,
  or any other Private Data.

DEVELOPMENT_RULES.md §19, §20:
  No sensitive data in logs or buyer-facing API responses.

AMBIGUITY RECORD — Stage 3.1 open items addressed in this module
----------------------------------------------------------------
#1  CycloneDX version policy:
      Not resolved.  The schema layer accepts any JSON string whose
      `format` field equals "CycloneDX".  Version-specific validation
      belongs to Stage 3.4 (Validation).

#2  Upload protocol (multipart vs JSON body):
      Resolved pragmatically.  This endpoint accepts a JSON body
      (application/json) containing the raw SBOM as the `content`
      string field.  This decision is reversible — the service and
      repository layers are protocol-agnostic.  The ambiguity is
      carried forward for explicit resolution in Stage 3.4.

#3  Canonical representation construction:
      Not resolved here.  Stage 3.5 (Normalization).

#4  Duplicate component handling:
      Not resolved here.  Stage 3.6 (Component Identity).
"""

from __future__ import annotations

import logging

from uuid import UUID
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Query as FastAPIQuery, status, Request
from sqlalchemy.orm import Session, Query, joinedload
from pydantic import ValidationError

from shared.database import get_session
from shared.auth import get_current_user, require_roles
from shared.models.user import User

from sbom_service.app.models.sbom_models import Component, SBOMUpload
from sbom_service.app.repositories.sbom_repository import SBOMRepository
from sbom_service.app.schemas.sbom_schemas import (
    SBOMUploadRequest,
    SBOMUploadResponse,
    SpdxChecksumSchema,
    SpdxMetadataResponse,
    SpdxPackageMetadataResponse,
    SpdxRelationshipResponse,
    SpdxUploadRequest,
)
from sbom_service.app.services.sbom_intake_service import SBOMIntakeService
from sbom_service.app.services.spdx_intake_service import SpdxIntakeService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/sbom", tags=["sbom"])


@router.get(
    "",
    response_model=List[SBOMUploadResponse],
    summary="List all SBOMs",
)
def list_sboms(
    skip: int = FastAPIQuery(default=0, ge=0),
    limit: int = FastAPIQuery(default=50, ge=1, le=100),
    all_tenants: bool = FastAPIQuery(default=False, description="Admin-only: list SBOMs across all tenants"),
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    if all_tenants and current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators may list SBOMs across all tenants",
        )

    query = session.query(SBOMUpload)
    if isinstance(query, Query):
        query = query.options(joinedload(SBOMUpload.application))
    if not (all_tenants and current_user.role == "admin"):
        query = query.filter(SBOMUpload.user_id == current_user.id)

    uploads = (
        query
        .order_by(SBOMUpload.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )
    return [SBOMUploadResponse.from_model(u) for u in uploads]


@router.get(
    "/{upload_id}",
    response_model=SBOMUploadResponse,
    summary="Get SBOM upload details",
)
def get_sbom(
    upload_id: UUID,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    is_admin = (current_user.role == "admin")
    query = session.query(SBOMUpload)
    if isinstance(query, Query):
        query = query.options(joinedload(SBOMUpload.application))
    if not is_admin:
        query = query.filter(SBOMUpload.user_id == current_user.id)
    upload = query.filter(SBOMUpload.id == upload_id).first()
    if not upload:
        raise HTTPException(status_code=404, detail="SBOM not found")

    return SBOMUploadResponse.from_model(upload)


@router.post(
    "/upload",
    response_model=SBOMUploadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a vendor SBOM",
    description=(
        "Accepts a raw SBOM payload (CycloneDX JSON serialised as a string), "
        "persists it as a pending SBOMUpload record linked to the vendor "
        "Application, and returns the upload identifier for downstream "
        "processing.  The raw content is NEVER returned. "
        "Accepts both application/json and multipart/form-data."
    ),
    openapi_extra={
        "requestBody": {
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "application_name": {"type": "string"},
                            "vendor": {"type": "string"},
                            "filename": {"type": "string"},
                            "format": {"type": "string", "default": "CycloneDX"},
                            "content": {"type": "string", "format": "binary"}
                        },
                        "required": ["application_name", "vendor", "content"]
                    }
                },
                "application/json": {
                    "schema": {
                        "$ref": "#/components/schemas/SBOMUploadRequest"
                    }
                }
            },
            "required": True
        }
    }
)
async def upload_sbom(
    request: Request,
    session: Session = Depends(get_session),
    current_user: User = Depends(require_roles("vendor")),
) -> SBOMUploadResponse:
    """
    POST /api/v1/sbom/upload

    Security:
      - 10 MB body limit enforced by RequestSizeLimitMiddleware.
      - Empty / whitespace-only content rejected.
      - Unsupported formats rejected with 422.
      - raw_content is never included in the response.
      - No raw SBOM or component data is logged.
    """
    from shared.security import sbom_upload_rate_limiter
    sbom_upload_rate_limiter.check(request, user_id=str(current_user.id))

    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        body = await request.json()
        try:
            req_data = SBOMUploadRequest(**body)
        except ValidationError as e:
            from fastapi.exceptions import RequestValidationError
            raise RequestValidationError(e.errors())
    elif "multipart/form-data" in content_type:
        form = await request.form()
        data = {
            "application_name": form.get("application_name"),
            "vendor": form.get("vendor"),
            "format": form.get("format", "CycloneDX")
        }
        if "filename" in form:
            data["filename"] = form.get("filename")
            
        content_val = form.get("content")
        if content_val is not None:
            if hasattr(content_val, "read"):
                try:
                    data["content"] = (await content_val.read()).decode("utf-8")
                except UnicodeDecodeError:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail="Uploaded SBOM file must be valid UTF-8 text",
                    )
            else:
                data["content"] = content_val
                
        try:
            req_data = SBOMUploadRequest(**data)
        except ValidationError as e:
            from fastapi.exceptions import RequestValidationError
            raise RequestValidationError(e.errors())
    else:
        raise HTTPException(status_code=415, detail="Unsupported media type")

    service = SBOMIntakeService(session)
    upload = service.ingest(
        application_name=req_data.application_name,
        vendor=req_data.vendor,
        filename=req_data.filename,
        format=req_data.format,
        content=req_data.content,
        user_id=current_user.id,
    )
    from shared.logging import audit_log
    audit_log(
        "sbom_service",
        "sbom_uploaded",
        f"Ingested SBOM upload {upload.id}",
        actor_id=str(current_user.id),
        tenant_id=str(current_user.id),
        resource_type="sbom_upload",
        resource_id=str(upload.id),
        outcome="success",
        extra={"filename": req_data.filename, "format": req_data.format},
    )
    return SBOMUploadResponse.from_model(
        upload,
        application_name=req_data.application_name,
        vendor=req_data.vendor,
    )


@router.post(
    "/upload/spdx",
    response_model=SBOMUploadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a vendor SPDX 2.2 / 2.3 JSON SBOM",
    description=(
        "Additive SPDX 2.2 / 2.3 JSON intake endpoint preserving document, package, "
        "relationship, checksum, license, supplier, and unsupported_fields metadata "
        "separately from the CycloneDX upload contract. Raw content is NEVER returned."
    ),
)
async def upload_spdx_sbom(
    request: Request,
    session: Session = Depends(get_session),
    current_user: User = Depends(require_roles("vendor")),
) -> SBOMUploadResponse:
    from shared.security import sbom_upload_rate_limiter
    sbom_upload_rate_limiter.check(request, user_id=str(current_user.id))

    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Request body must be valid JSON",
            )
        if not isinstance(body, dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Request body must be a JSON object",
            )
        try:
            req_data = SpdxUploadRequest(**body)
        except ValidationError as e:
            from fastapi.exceptions import RequestValidationError
            raise RequestValidationError(e.errors())
    elif "multipart/form-data" in content_type:
        form = await request.form()
        data = {
            "application_name": form.get("application_name"),
            "vendor": form.get("vendor"),
        }
        if "filename" in form:
            data["filename"] = form.get("filename")
        content_val = form.get("content")
        if content_val is not None:
            if hasattr(content_val, "read"):
                try:
                    data["content"] = (await content_val.read()).decode("utf-8")
                except UnicodeDecodeError:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail="Uploaded SPDX file must be valid UTF-8 text",
                    )
            else:
                data["content"] = content_val
        try:
            req_data = SpdxUploadRequest(**data)
        except ValidationError as e:
            from fastapi.exceptions import RequestValidationError
            raise RequestValidationError(e.errors())
    else:
        raise HTTPException(status_code=415, detail="Unsupported media type")

    service = SpdxIntakeService(session)
    upload, doc_meta = service.ingest_spdx(
        application_name=req_data.application_name,
        vendor=req_data.vendor,
        filename=req_data.filename,
        content=req_data.content,
        user_id=current_user.id,
    )
    from shared.logging import audit_log
    audit_log(
        "sbom_service",
        "spdx_sbom_uploaded",
        f"Ingested SPDX SBOM upload {upload.id}",
        actor_id=str(current_user.id),
        tenant_id=str(current_user.id),
        resource_type="sbom_upload",
        resource_id=str(upload.id),
        outcome="success",
        extra={
            "filename": req_data.filename,
            "format": "SPDX",
            "spdx_version": doc_meta.spdx_version,
            "source_document_sha256": doc_meta.source_document_sha256,
        },
    )
    return SBOMUploadResponse.from_model(
        upload,
        application_name=req_data.application_name,
        vendor=req_data.vendor,
    )


@router.get(
    "/{upload_id}/spdx",
    response_model=SpdxMetadataResponse,
    summary="Retrieve persisted SPDX metadata for an upload",
)
def get_spdx_metadata(
    upload_id: UUID,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
) -> SpdxMetadataResponse:
    is_admin = current_user.role == "admin"
    query = session.query(SBOMUpload)
    if not is_admin:
        query = query.filter(SBOMUpload.user_id == current_user.id)
    upload = query.filter(SBOMUpload.id == upload_id).first()
    if not upload:
        raise HTTPException(status_code=404, detail="SBOM not found")

    repo = SBOMRepository(session)
    bundle = repo.get_spdx_metadata(upload.id)
    if bundle is None:
        raise HTTPException(status_code=404, detail="SPDX metadata not found for this upload")

    doc_meta, pkg_rows, rel_rows = bundle
    comp_map = {
        c.id: c
        for c in session.query(Component).filter(Component.sbom_upload_id == upload.id).all()
    }
    packages = []
    for p in pkg_rows:
        comp = comp_map.get(p.component_id)
        packages.append(
            SpdxPackageMetadataResponse(
                component_id=p.component_id,
                spdx_id=p.spdx_id,
                name=comp.name if comp else None,
                version=comp.version if comp else None,
                purl=comp.purl if comp else None,
                purpose=p.purpose,
                supplier=p.supplier,
                license_concluded=p.license_concluded,
                license_declared=p.license_declared,
                checksums=[SpdxChecksumSchema(**c) for c in (p.checksums or [])],
            )
        )
    relationships = [
        SpdxRelationshipResponse(
            position=r.position,
            spdx_element_id=r.spdx_element_id,
            relationship_type=r.relationship_type,
            related_spdx_element=r.related_spdx_element,
        )
        for r in rel_rows
    ]
    return SpdxMetadataResponse(
        upload_id=doc_meta.sbom_upload_id,
        spdx_version=doc_meta.spdx_version,
        document_spdx_id=doc_meta.document_spdx_id,
        document_name=doc_meta.document_name,
        document_namespace=doc_meta.document_namespace,
        source_document_sha256=doc_meta.source_document_sha256,
        unsupported_fields=list(doc_meta.unsupported_fields or []),
        packages=packages,
        relationships=relationships,
        created_at=doc_meta.created_at,
    )
