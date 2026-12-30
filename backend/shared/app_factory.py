"""
FastAPI application factory.

Creates a consistently configured FastAPI instance for any service,
wiring up:
  - API versioning prefix
  - exception handlers
  - health endpoint
  - structured logging
  - security middleware (headers, request-size limits)
  - lifespan hooks with audit logging
  - fail-closed configuration validation
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import os
import re
from typing import AsyncIterator, Callable
import uuid

from fastapi import APIRouter, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware

from .config import get_db_settings, get_settings, validate_config
from .database import get_engine, init_engine
from .exceptions import register_exception_handlers
from .logging import audit_log, reset_correlation_id, set_correlation_id, setup_logging
from .schemas import HealthResponse, ReadinessResponse
from .security import (
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
)
from .rate_limit import extract_client_ip

APP_VERSION = "0.1.0"
DEFAULT_CORS_ALLOW_HEADERS = (
    "Authorization",
    "Content-Type",
    "Accept",
    "X-Correlation-ID",
    "X-Request-ID",
)
_DEPLOYED_ENVIRONMENTS = frozenset({"local_dev", "production", "stage_g"})
_SHARE_TOKEN_PATH_RE = re.compile(r"(/api/v1/verification/shares/)(?!lookup(?:/|$))([^/?#]+)")


def _safe_audit_path(request: Request) -> str:
    """Return a log-safe route template or redacted path without query strings or share tokens."""
    route = request.scope.get("route")
    route_path = getattr(route, "path", None)
    if isinstance(route_path, str) and route_path.startswith("/"):
        return route_path
    return _SHARE_TOKEN_PATH_RE.sub(r"\1[REDACTED]", request.url.path)


def _get_readiness_timeout() -> float:
    raw = os.environ.get("READINESS_TIMEOUT_SECONDS", "2.0").strip()
    try:
        value = float(raw)
    except ValueError:
        return 2.0
    return max(0.2, min(value, 10.0))


def _check_database_ready() -> str:
    """Bounded, non-disclosing PostgreSQL/database readiness probe."""
    try:
        engine = get_engine()
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return "ok"
    except Exception:
        return "unavailable"


def _check_redis_ready(timeout_seconds: float) -> str:
    """Bounded, non-disclosing Redis readiness probe."""
    redis_url = os.environ.get("REDIS_URL", "").strip()
    env_name = os.environ.get("ENVIRONMENT", "").strip().lower()
    if not redis_url:
        return "unavailable" if env_name in _DEPLOYED_ENVIRONMENTS else "unconfigured"
    try:
        from shared.config import validate_redis_url
        import redis as redis_lib  # type: ignore

        validated_url = validate_redis_url(
            redis_url,
            environment=env_name,
            require_explicit=(env_name in _DEPLOYED_ENVIRONMENTS),
        )
        client = redis_lib.Redis.from_url(
            validated_url,
            decode_responses=True,
            socket_connect_timeout=timeout_seconds,
            socket_timeout=timeout_seconds,
        )
        try:
            return "ok" if bool(client.ping()) else "unavailable"
        finally:
            close_fn = getattr(client, "close", None)
            if callable(close_fn):
                close_fn()
    except Exception:
        return "unavailable"


def _check_readiness_sync() -> dict[str, str]:
    timeout_seconds = _get_readiness_timeout()
    return {
        "database": _check_database_ready(),
        "redis": _check_redis_ready(timeout_seconds),
    }


def create_app(
    service_name: str,
    title: str,
    description: str,
    *,
    domain_router: APIRouter | None = None,
    on_startup: Callable[[], None] | None = None,
) -> FastAPI:
    """
    Build a fully-wired FastAPI application for *service_name*.

    Parameters
    ----------
    service_name:
        Identifier matching the architecture (e.g. ``sbom_service``).
    title:
        Human-readable title shown in OpenAPI docs.
    description:
        Short description shown in OpenAPI docs.
    domain_router:
        Optional APIRouter carrying the service's domain routes.
        Mounted under ``/api/v1/{prefix}``.
    on_startup:
        Optional synchronous startup hook executed inside the lifespan
        context after database initialization.
    """
    settings = get_settings(service_name)
    logger = setup_logging(service_name, level=settings.log_level)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        audit_log(service_name, "startup", f"Starting {service_name}")
        try:
            db_settings = get_db_settings()
            # Validate configuration — fail closed on missing secrets
            validate_config(db_settings, service_name=service_name)
            
            from .crypto.config import get_crypto_profile
            # Validates CRYPTO_PROFILE and all associated artifacts/VK hashes
            get_crypto_profile()
            

            
            init_engine(db_settings)
            audit_log(service_name, "db_init", "Database engine initialised")
            if on_startup is not None:
                on_startup()
        except Exception as exc:
            # Log the failure type but not credentials
            logger.error(
                "Application failed to initialize (%s) — "
                "service cannot start.",
                type(exc).__name__,
            )
            raise exc
        yield
        audit_log(service_name, "shutdown", f"Shutting down {service_name}")

    is_production = os.environ.get("ENVIRONMENT", "").strip().lower() == "production"
    app = FastAPI(
        title=title,
        description=description,
        version=APP_VERSION,
        docs_url=None if is_production else "/api/v1/docs",
        redoc_url=None if is_production else "/api/v1/redoc",
        openapi_url=None if is_production else "/api/v1/openapi.json",
        lifespan=lifespan,
    )

    # --- Security middleware ------------------------------------------
    # Order matters: security headers wrap everything, size limit is inner.
    cors_origins_raw = os.environ.get(
        "CORS_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,http://localhost:8000"
    )
    allowed_origins = [o.strip() for o in cors_origins_raw.split(",") if o.strip()]
    cors_headers_raw = os.environ.get("CORS_ALLOW_HEADERS", "")
    if cors_headers_raw.strip():
        allowed_headers = [
            h.strip() for h in cors_headers_raw.split(",") if h.strip() and h.strip() != "*"
        ] or list(DEFAULT_CORS_ALLOW_HEADERS)
    else:
        allowed_headers = list(DEFAULT_CORS_ALLOW_HEADERS)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        # The session contract uses an Authorization header, not cookies.
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=allowed_headers,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    # RequestSizeLimitMiddleware is a raw ASGI middleware (Stage 4.7 hardened)
    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=10 * 1024 * 1024)

    class CorrelationAndAuditMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):
            corr_id = (
                request.headers.get("X-Correlation-ID")
                or request.headers.get("X-Request-ID")
                or str(uuid.uuid4())
            )
            token = set_correlation_id(corr_id)
            try:
                response = await call_next(request)
                response.headers["X-Correlation-ID"] = corr_id
                if response.status_code in (401, 403) and not getattr(request.state, "_audit_logged", False):
                    safe_path = _safe_audit_path(request)
                    audit_log(
                        service_name,
                        "auth_denied" if response.status_code == 401 else "authorization_denied",
                        f"HTTP {response.status_code} on {request.method} {safe_path}",
                        outcome="denied",
                        source_ip=extract_client_ip(request),
                        correlation_id=corr_id,
                        extra={
                            "method": request.method,
                            "path": safe_path,
                            "status_code": response.status_code,
                        },
                    )
                return response
            finally:
                reset_correlation_id(token)

    app.add_middleware(CorrelationAndAuditMiddleware)

    # --- Exception handlers -------------------------------------------
    register_exception_handlers(app)

    # --- Health & readiness endpoints ---------------------------------
    health_router = APIRouter()

    @health_router.get(
        "/api/v1/health",
        response_model=HealthResponse,
        tags=["health"],
    )
    async def health() -> HealthResponse:
        return HealthResponse(
            service=service_name,
            status="healthy",
            version=APP_VERSION,
        )

    @health_router.get(
        "/api/v1/ready",
        response_model=ReadinessResponse,
        tags=["health"],
    )
    async def ready():
        checks = await run_in_threadpool(_check_readiness_sync)
        db_ok = checks.get("database") == "ok"
        redis_ok = checks.get("redis") in ("ok", "unconfigured")
        is_ready = db_ok and redis_ok
        payload = ReadinessResponse(
            service=service_name,
            status="ready" if is_ready else "not_ready",
            version=APP_VERSION,
            checks=checks,
        )
        return JSONResponse(
            status_code=200 if is_ready else 503,
            content=payload.model_dump(),
        )

    app.include_router(health_router)

    # --- Domain router ------------------------------------------------
    if domain_router is not None:
        app.include_router(domain_router)

    return app
