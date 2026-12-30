"""
Database connection abstraction.

Provides a SQLAlchemy engine factory, session dependency for FastAPI,
and the declarative Base used by all service models.

All microservices share one PostgreSQL 16 instance (DATABASE_SCHEMA.md).
Logical separation is achieved through PostgreSQL schemas:
  sbom, vulnerability, policy, zkp, verification
and enforced with Row-Level Security (RLS) and least-privilege runtime roles.

Service names (sbom_service, etc.) are NOT the same as SQL schema names.
"""

from __future__ import annotations

import re
from typing import Any, Generator
from uuid import UUID

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from .config import DatabaseSettings, get_db_settings

Base = declarative_base()

_engine: Engine | None = None
_SessionLocal: sessionmaker | None = None

# The five logical SQL schemas mandated by DATABASE_SCHEMA.md
SQL_SCHEMAS = ("sbom", "vulnerability", "policy", "zkp", "verification")

TENANT_USER_ID_INFO_KEY = "tenant_user_id"
SYSTEM_PRINCIPAL_INFO_KEY = "system_principal"
ALLOWED_SYSTEM_PRINCIPALS = frozenset({"vulnerability_scheduler"})


def validate_tenant_uuid(user_id: UUID | str) -> str:
    """Validate and normalize a tenant user UUID string."""
    if isinstance(user_id, UUID):
        return str(user_id)
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("Invalid tenant user_id")
    return str(UUID(user_id.strip()))


def _apply_pg_tenant_context(conn_or_session, uid_str: str) -> None:
    """Apply transaction-local PostgreSQL tenant context via parameterized set_config."""
    conn_or_session.execute(
        text("SELECT set_config('app.current_user_id', :uid, true), set_config('app.system_principal', '', true)"),
        {"uid": uid_str},
    )


def _apply_pg_system_principal(conn_or_session, principal: str) -> None:
    """Apply transaction-local PostgreSQL system principal and clear any user context."""
    conn_or_session.execute(
        text("SELECT set_config('app.current_user_id', '', true), set_config('app.system_principal', :p, true)"),
        {"p": principal},
    )


def set_session_system_principal(session: Session, principal: str) -> None:
    """
    Bind an explicit validated system principal (e.g. 'vulnerability_scheduler')
    to a background worker Session, ensuring no human user context is active.
    """
    if not isinstance(principal, str) or principal not in ALLOWED_SYSTEM_PRINCIPALS:
        raise ValueError(f"Unsupported system principal: {principal!r}")

    session.info.pop(TENANT_USER_ID_INFO_KEY, None)
    session.info[SYSTEM_PRINCIPAL_INFO_KEY] = principal

    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        _apply_pg_system_principal(session, principal)


def set_session_tenant_user_id(session: Session, user_id: UUID | str | None) -> None:
    """
    Bind a validated tenant user_id to a SQLAlchemy Session and apply it
    transaction-locally on PostgreSQL. Clears any system principal.
    """
    session.info.pop(SYSTEM_PRINCIPAL_INFO_KEY, None)
    if user_id is None:
        clear_session_tenant_user_id(session)
        return

    uid_str = validate_tenant_uuid(user_id)
    session.info[TENANT_USER_ID_INFO_KEY] = uid_str

    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        _apply_pg_tenant_context(session, uid_str)


def clear_session_tenant_user_id(session: Session) -> None:
    """Clear bound tenant and system principal context from a SQLAlchemy Session."""
    session.info.pop(TENANT_USER_ID_INFO_KEY, None)
    session.info.pop(SYSTEM_PRINCIPAL_INFO_KEY, None)
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql" and session.in_transaction():
        _apply_pg_tenant_context(session, "")


@event.listens_for(Session, "after_begin")
def _propagate_tenant_context_after_begin(session: Session, transaction, connection) -> None:
    """
    Ensure every PostgreSQL transaction (including post-commit and nested SAVEPOINT
    transactions) receives either the session's tenant user context or its
    background system principal context, never both.
    """
    if connection.dialect.name != "postgresql":
        return
    uid_str = session.info.get(TENANT_USER_ID_INFO_KEY)
    if uid_str:
        _apply_pg_tenant_context(connection, uid_str)
        return
    sys_principal = session.info.get(SYSTEM_PRINCIPAL_INFO_KEY)
    if sys_principal in ALLOWED_SYSTEM_PRINCIPALS:
        _apply_pg_system_principal(connection, sys_principal)


_SAFE_SCHEMA_RE = re.compile(r"^[a-z_][a-z0-9_]*$")


def init_engine(settings: DatabaseSettings | None = None) -> Engine:
    """Create the module-level engine and session factory.

    Returns the engine so callers can inspect it if needed.
    """
    global _engine, _SessionLocal
    if settings is None:
        settings = get_db_settings()
    url = settings.url
    engine_kwargs: dict[str, Any] = {
        "echo": settings.echo,
        "pool_pre_ping": True,
    }
    if not str(url).startswith("sqlite"):
        engine_kwargs.update(
            {
                "pool_size": settings.pool_size,
                "max_overflow": settings.max_overflow,
                "pool_timeout": settings.pool_timeout,
                "pool_recycle": settings.pool_recycle,
            }
        )
    _engine = create_engine(url, **engine_kwargs)
    _SessionLocal = sessionmaker(
        bind=_engine, autocommit=False, autoflush=False
    )
    return _engine


def get_engine() -> Engine:
    """Return the current engine, initialising if necessary."""
    if _engine is None:
        init_engine()
    return _engine


def get_session() -> Generator[Session, None, None]:
    """FastAPI dependency that yields a database session."""
    if _SessionLocal is None:
        init_engine()
    session = _SessionLocal()
    try:
        yield session
    finally:
        session.info.pop(TENANT_USER_ID_INFO_KEY, None)
        session.info.pop(SYSTEM_PRINCIPAL_INFO_KEY, None)
        session.close()


def ensure_schemas(engine: Engine) -> None:
    """Create the five logical PostgreSQL schemas if they do not exist.

    Schema identifiers are validated against the static ``SQL_SCHEMAS``
    allowlist and a strict identifier regex before quoting. This is idempotent.
    """
    with engine.connect() as conn:
        for schema in SQL_SCHEMAS:
            if schema not in SQL_SCHEMAS or not _SAFE_SCHEMA_RE.match(schema):
                raise ValueError(f"Refusing to create disallowed schema identifier: {schema!r}")
            quoted = engine.dialect.identifier_preparer.quote_schema(schema)
            conn.execute(text(f"CREATE SCHEMA IF NOT EXISTS {quoted}"))
        conn.commit()
