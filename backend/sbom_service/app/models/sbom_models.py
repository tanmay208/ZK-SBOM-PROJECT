"""
SBOM schema models.

DATABASE_SCHEMA.md §1 — sbom schema:
  Owner: sbom_service
  Purpose: Stores private SBOM data, vendor metadata, and intermediate
           component representations required for generating the SBOM commitment.

SECURITY_BOUNDARY.md §4:
  sbom schema contains Private Data. Restricted access.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    CHAR,
    CheckConstraint,
    Column,
    DateTime,
    Enum,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.types import Uuid
from sqlalchemy.orm import relationship

_JSON_ARRAY_TYPE = JSON().with_variant(JSONB(), "postgresql")

from shared.database import Base


class Application(Base):
    """A registered vendor application whose SBOMs are managed."""

    __tablename__ = "applications"
    __table_args__ = (
        UniqueConstraint(
            "name", "vendor", "user_id",
            name="uq_sbom_applications_name_vendor_user",
        ),
        CheckConstraint(
            "(is_active = true AND archived_at IS NULL) OR "
            "(is_active = false AND archived_at IS NOT NULL)",
            name="chk_sbom_applications_archival",
        ),
        {"schema": "sbom"},
    )

    id = Column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    name = Column(String(255), nullable=False)
    vendor = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    user_id = Column(
        Uuid,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    is_active = Column(
        Boolean, nullable=False, default=True, server_default=func.true()
    )
    archived_at = Column(
        DateTime(timezone=True), nullable=True
    )
    created_at = Column(
        DateTime, nullable=False, server_default=func.now()
    )
    updated_at = Column(
        DateTime, nullable=False, server_default=func.now(), onupdate=func.now()
    )

    sbom_uploads = relationship(
        "SBOMUpload", back_populates="application", cascade="all, delete-orphan"
    )


Index(
    "ix_sbom_applications_vendor",
    Application.vendor,
)
Index(
    "ix_sbom_applications_user_id",
    Application.user_id,
)
Index(
    "ix_sbom_applications_user_active",
    Application.user_id,
    Application.is_active,
)


class SBOMUpload(Base):
    """A single SBOM upload/generation event."""

    __tablename__ = "sbom_uploads"
    __table_args__ = {"schema": "sbom"}

    id = Column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    application_id = Column(
        Uuid,
        ForeignKey("sbom.applications.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id = Column(Uuid, nullable=True)
    filename = Column(String(512), nullable=True)
    format = Column(String(50), nullable=False, default="CycloneDX")
    spec_version = Column(String(20), nullable=True)
    status = Column(
        String(20),
        nullable=False,
        default="pending",
    )
    sbom_root = Column(String(128), nullable=True)
    component_count = Column(Integer, nullable=True)
    raw_content = Column(Text, nullable=True)
    created_at = Column(
        DateTime, nullable=False, server_default=func.now()
    )

    application = relationship("Application", back_populates="sbom_uploads")
    components = relationship(
        "Component", back_populates="sbom_upload", cascade="all, delete-orphan"
    )


Index(
    "ix_sbom_uploads_application_id",
    SBOMUpload.application_id,
)
Index(
    "ix_sbom_uploads_status",
    SBOMUpload.status,
)


class Component(Base):
    """A parsed/normalised component extracted from an SBOM."""

    __tablename__ = "components"
    __table_args__ = (
        UniqueConstraint("id", "sbom_upload_id", name="uq_sbom_components_id_upload"),
        {"schema": "sbom"},
    )

    id = Column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    sbom_upload_id = Column(
        Uuid,
        ForeignKey("sbom.sbom_uploads.id", ondelete="CASCADE"),
        nullable=False,
    )
    name = Column(String(512), nullable=False)
    version = Column(String(128), nullable=True)
    purl = Column(String(1024), nullable=True)
    purl_canonical = Column(String(1024), nullable=True)
    component_hash = Column(String(128), nullable=True)
    position = Column(Integer, nullable=True)
    created_at = Column(
        DateTime, nullable=False, server_default=func.now()
    )

    sbom_upload = relationship("SBOMUpload", back_populates="components")


Index(
    "ix_sbom_components_sbom_upload_id",
    Component.sbom_upload_id,
)
Index(
    "ix_sbom_components_purl",
    Component.purl,
)


class SpdxDocumentMetadata(Base):
    """Document-level metadata for SPDX 2.2 / 2.3 uploads (Migration 029)."""

    __tablename__ = "spdx_document_metadata"
    __table_args__ = (
        CheckConstraint(
            "spdx_version IN ('SPDX-2.2', 'SPDX-2.3')",
            name="chk_spdx_doc_meta_version",
        ),
        {"schema": "sbom"},
    )

    sbom_upload_id = Column(
        Uuid,
        ForeignKey("sbom.sbom_uploads.id", ondelete="CASCADE"),
        primary_key=True,
        nullable=False,
    )
    spdx_version = Column(String(16), nullable=False)
    document_spdx_id = Column(String(255), nullable=False)
    document_name = Column(String(512), nullable=False)
    document_namespace = Column(String(1024), nullable=True)
    source_document_sha256 = Column(CHAR(64), nullable=False)
    unsupported_fields = Column(_JSON_ARRAY_TYPE, nullable=False, default=list)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    sbom_upload = relationship("SBOMUpload", backref="spdx_document_metadata")


Index("ix_spdx_doc_meta_sha256", SpdxDocumentMetadata.source_document_sha256)


class SpdxPackageMetadata(Base):
    """Package-level SPDX metadata bound to a single component and upload (Migration 029)."""

    __tablename__ = "spdx_package_metadata"
    __table_args__ = (
        ForeignKeyConstraint(
            ["component_id", "sbom_upload_id"],
            ["sbom.components.id", "sbom.components.sbom_upload_id"],
            name="fk_spdx_pkg_meta_component_upload",
            ondelete="CASCADE",
        ),
        UniqueConstraint("sbom_upload_id", "spdx_id", name="uq_spdx_pkg_meta_upload_spdx_id"),
        {"schema": "sbom"},
    )

    component_id = Column(Uuid, primary_key=True, nullable=False)
    sbom_upload_id = Column(
        Uuid,
        ForeignKey("sbom.sbom_uploads.id", ondelete="CASCADE"),
        nullable=False,
    )
    spdx_id = Column(String(255), nullable=False)
    purpose = Column(String(64), nullable=True)
    supplier = Column(String(512), nullable=True)
    license_concluded = Column(String(512), nullable=True)
    license_declared = Column(String(512), nullable=True)
    checksums = Column(_JSON_ARRAY_TYPE, nullable=False, default=list)


Index("ix_spdx_pkg_meta_upload_id", SpdxPackageMetadata.sbom_upload_id)


class SpdxRelationship(Base):
    """Ordered SPDX relationship entry associated with an upload (Migration 029)."""

    __tablename__ = "spdx_relationships"
    __table_args__ = (
        CheckConstraint("position >= 0", name="chk_spdx_rel_position_nonneg"),
        UniqueConstraint("sbom_upload_id", "position", name="uq_spdx_rel_upload_position"),
        {"schema": "sbom"},
    )

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    sbom_upload_id = Column(
        Uuid,
        ForeignKey("sbom.sbom_uploads.id", ondelete="CASCADE"),
        nullable=False,
    )
    position = Column(Integer, nullable=False)
    spdx_element_id = Column(String(255), nullable=False)
    relationship_type = Column(String(64), nullable=False)
    related_spdx_element = Column(String(255), nullable=False)


Index("ix_spdx_rel_upload_id", SpdxRelationship.sbom_upload_id)
