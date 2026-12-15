"""
Durable PostgreSQL-backed security audit event model and persistence (Phase 3B-B).

Persists structured, redacted, allowlisted security events into `public.audit_events`
which is protected by:
- Append-only immutability trigger (`trg_audit_events_immutable`).
- Least-privilege SELECT/INSERT-only runtime grants.
- ENABLE + FORCE ROW LEVEL SECURITY.
"""
from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Column, DateTime, String, Text, Uuid, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session
from sqlalchemy.types import JSON

from shared.database import Base
from shared.security import PRIVATE_FIELD_NAMES, sanitize_log_message

ALLOWED_AUDIT_OUTCOMES = frozenset({"success", "denied", "failure", "error"})

ALLOWED_METADATA_KEYS = frozenset({
    "role",
    "old_role",
    "new_role",
    "scope",
    "retry_after",
    "status",
    "attempt",
    "job_id",
    "snapshot_id",
    "policy_id",
    "certificate_id",
    "share_id",
    "reason",
    "method",
    "path",
    "status_code",
    "is_active",
    "filename",
    "format",
    "source_identity",
    "record_count",
    "actor_type",
    "system_principal",
    "source_key",
    "worker_id",
})

_SENSITIVE_KEY_SUBSTRINGS = (
    "password",
    "secret",
    "token",
    "key",
    "hash",
    "witness",
    "merkle",
    "smt",
    "raw_sbom",
    "raw_content",
    "purl",
    "certificate_data",
    "proof_artifact",
    "cookie",
)


class AuditEvent(Base):
    """Append-only durable security audit event record."""

    __tablename__ = "audit_events"
    __table_args__ = {"schema": "public"}

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    occurred_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    actor_user_id = Column(Uuid, nullable=True)
    tenant_user_id = Column(Uuid, nullable=True)
    service_name = Column(String(64), nullable=False)
    action = Column(String(128), nullable=False)
    resource_type = Column(String(64), nullable=True)
    resource_id = Column(String(128), nullable=True)
    outcome = Column(String(32), nullable=False, default="success")
    correlation_id = Column(String(128), nullable=True)
    source_ip = Column(String(64), nullable=True)
    detail = Column(Text, nullable=True)
    metadata_json = Column(JSON().with_variant(JSONB, "postgresql"), nullable=False, default=dict)


def _safe_uuid(value: Any) -> uuid.UUID | None:
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return value
    try:
        s = str(value).strip()
        if not s:
            return None
        return uuid.UUID(s)
    except (ValueError, TypeError, AttributeError):
        return None


def sanitize_audit_metadata(extra: dict[str, Any] | None) -> dict[str, Any]:
    """Allowlist and sanitize structured metadata before persistence."""
    if not isinstance(extra, dict):
        return {}
    clean: dict[str, Any] = {}
    for raw_k, raw_v in extra.items():
        k_str = str(raw_k)
        k_lower = k_str.lower()
        if k_lower in PRIVATE_FIELD_NAMES or any(s in k_lower for s in _SENSITIVE_KEY_SUBSTRINGS):
            clean[k_str] = "[REDACTED]"
            continue
        if k_lower not in ALLOWED_METADATA_KEYS:
            continue
        if isinstance(raw_v, str):
            clean[k_str] = sanitize_log_message(raw_v)[:512]
        elif isinstance(raw_v, (int, float, bool)) or raw_v is None:
            clean[k_str] = raw_v
        else:
            clean[k_str] = sanitize_log_message(str(raw_v))[:512]
    return clean


def persist_audit_event(
    db: Session | None = None,
    *,
    service_name: str,
    action: str,
    detail: str = "",
    actor_id: Any = None,
    tenant_id: Any = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    outcome: str = "success",
    correlation_id: str | None = None,
    source_ip: str | None = None,
    extra: dict[str, Any] | None = None,
    transactional: bool = False,
    raise_on_error: bool = False,
) -> uuid.UUID | None:
    """
    Persist a structured audit event into `public.audit_events`.

    - When `transactional=True` and `db` is provided, adds `AuditEvent` to `db`
      so it commits/rolls back atomically with the business transaction.
    - When `transactional=False` (or `db is None`), uses `app_security.record_system_audit_event`
      on PostgreSQL in a dedicated short transaction so auth/rate-limit denials
      survive HTTP error responses.
    """
    from shared.logging import get_correlation_id

    event_id = uuid.uuid4()
    norm_outcome = outcome if outcome in ALLOWED_AUDIT_OUTCOMES else "error"
    actor_uuid = _safe_uuid(actor_id)
    tenant_uuid = _safe_uuid(tenant_id) or actor_uuid
    corr = (correlation_id or get_correlation_id() or "")[:128] or None
    safe_detail = sanitize_log_message(str(detail))[:2048] if detail else None
    safe_meta = sanitize_audit_metadata(extra)

    try:
        if transactional and db is not None:
            ev = AuditEvent(
                id=event_id,
                actor_user_id=actor_uuid,
                tenant_user_id=tenant_uuid,
                service_name=str(service_name)[:64],
                action=str(action)[:128],
                resource_type=str(resource_type)[:64] if resource_type else None,
                resource_id=str(resource_id)[:128] if resource_id else None,
                outcome=norm_outcome,
                correlation_id=corr,
                source_ip=str(source_ip)[:64] if source_ip else None,
                detail=safe_detail,
                metadata_json=safe_meta,
            )
            db.add(ev)
            return event_id

        # Out-of-band / non-transactional durable persistence
        from shared import database as shared_db

        engine = None
        if db is not None and callable(getattr(db, "get_bind", None)):
            try:
                engine = db.get_bind()
            except Exception:
                engine = None
        if engine is None:
            engine = shared_db._engine
        if engine is None:
            return None

        if engine.dialect.name == "postgresql":
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "SELECT app_security.record_system_audit_event("
                        ":p_id, :p_actor, :p_tenant, :p_svc, :p_act, "
                        ":p_rtype, :p_rid, :p_out, :p_corr, :p_ip, :p_det, CAST(:p_meta AS jsonb)"
                        ")"
                    ),
                    {
                        "p_id": event_id,
                        "p_actor": actor_uuid,
                        "p_tenant": tenant_uuid,
                        "p_svc": str(service_name)[:64],
                        "p_act": str(action)[:128],
                        "p_rtype": str(resource_type)[:64] if resource_type else None,
                        "p_rid": str(resource_id)[:128] if resource_id else None,
                        "p_out": norm_outcome,
                        "p_corr": corr,
                        "p_ip": str(source_ip)[:64] if source_ip else None,
                        "p_det": safe_detail,
                        "p_meta": json.dumps(safe_meta),
                    },
                )
            return event_id
        else:
            with Session(bind=engine) as s:
                ev = AuditEvent(
                    id=event_id,
                    actor_user_id=actor_uuid,
                    tenant_user_id=tenant_uuid,
                    service_name=str(service_name)[:64],
                    action=str(action)[:128],
                    resource_type=str(resource_type)[:64] if resource_type else None,
                    resource_id=str(resource_id)[:128] if resource_id else None,
                    outcome=norm_outcome,
                    correlation_id=corr,
                    source_ip=str(source_ip)[:64] if source_ip else None,
                    detail=safe_detail,
                    metadata_json=safe_meta,
                )
                s.add(ev)
                s.commit()
            return event_id
    except Exception as exc:
        if raise_on_error:
            raise
        try:
            sys.stderr.write(f"[AUDIT PERSISTENCE FAILURE] {type(exc).__name__}: {exc}\n")
        except Exception:
            pass
        return None
