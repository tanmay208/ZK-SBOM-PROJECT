"""
Distributed Redis-backed sliding-window rate limiting (Phase 3B-A).

Design:
- Uses atomic Lua script (ZREMRANGEBYSCORE + ZCARD + ZRANGE + ZADD + PEXPIRE)
  over Redis sorted sets for race-safe enforcement across multiple API containers.
- Explicit key namespace (`zkp_rl:<scope>:<hmac_digest>`) isolated from ZKP
  queue keys (`zkp:proof_jobs*`).
- Privacy-preserving HMAC-SHA256 digests for Redis keys (no raw emails,
  usernames, bearer tokens, or passwords in Redis keys).
- Deterministic failure semantics:
  - Security-sensitive limiters (`fail_closed=True`) return HTTP 503 when Redis
    is unavailable and NEVER silently fall back to process-local counters.
  - Read-only / low-risk limiters (`fail_closed=False`) log a warning and
    explicitly allow traffic when Redis is unavailable.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request, status

logger = logging.getLogger("shared.rate_limit")

RATE_LIMIT_KEY_PREFIX = os.getenv("RATE_LIMIT_KEY_PREFIX", "zkp_rl")

# Atomic sliding-window Lua script:
# KEYS[1] = rate limit key
# ARGV[1] = now_ms
# ARGV[2] = window_ms
# ARGV[3] = max_requests
# ARGV[4] = unique_member
# Returns {allowed (1|0), current_count, retry_after_seconds}
_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local max_req = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now_ms - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= max_req then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local oldest_ms = now_ms
    if oldest and #oldest >= 2 then
        oldest_ms = tonumber(oldest[2])
    end
    local retry_ms = math.max(1000, (oldest_ms + window_ms) - now_ms)
    return {0, count, math.ceil(retry_ms / 1000)}
end

redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms + 1000)
return {1, count + 1, 0}
"""


class RateLimitBackendUnavailable(RuntimeError):
    """Raised when the distributed Redis rate-limit backend is unreachable."""


@dataclass(frozen=True)
class RateLimitPolicy:
    scope: str
    default_max_requests: int
    default_window_seconds: int
    fail_closed: bool = True
    env_prefix: str = ""

    @property
    def max_requests(self) -> int:
        if self.env_prefix:
            raw = os.getenv(f"RATE_LIMIT_{self.env_prefix}_MAX")
            if raw and raw.isdigit() and int(raw) > 0:
                return int(raw)
        return self.default_max_requests

    @property
    def window_seconds(self) -> int:
        if self.env_prefix:
            raw = os.getenv(f"RATE_LIMIT_{self.env_prefix}_WINDOW")
            if raw and raw.isdigit() and int(raw) > 0:
                return int(raw)
        return self.default_window_seconds


RATE_LIMIT_POLICIES: dict[str, RateLimitPolicy] = {
    "auth_login": RateLimitPolicy("auth_login", 10, 60, fail_closed=True, env_prefix="AUTH_LOGIN"),
    "auth_login_account": RateLimitPolicy("auth_login_acct", 10, 60, fail_closed=True, env_prefix="AUTH_LOGIN_ACCT"),
    "auth_register": RateLimitPolicy("auth_register", 10, 60, fail_closed=True, env_prefix="AUTH_REGISTER"),
    "zkp_generate": RateLimitPolicy("zkp_generate", 10, 60, fail_closed=True, env_prefix="ZKP_GENERATE"),
    "sbom_upload": RateLimitPolicy("sbom_upload", 20, 60, fail_closed=True, env_prefix="SBOM_UPLOAD"),
    "admin_ops": RateLimitPolicy("admin_ops", 120, 60, fail_closed=True, env_prefix="ADMIN_OPS"),
    "public_cert_validate": RateLimitPolicy("public_cert", 60, 60, fail_closed=False, env_prefix="PUBLIC_CERT"),
    "api_authenticated": RateLimitPolicy("api_auth", 120, 60, fail_closed=False, env_prefix="API_AUTH"),
}


def _digest_identifier(raw_identifier: str) -> str:
    """Compute a privacy-preserving HMAC-SHA256 digest for Redis key construction."""
    secret = (
        os.environ.get("RATE_LIMIT_KEY_SECRET")
        or os.environ.get("JWT_SECRET_KEY")
        or "zkp-sbom-rl-ephemeral"
    )
    return hmac.new(
        secret.encode("utf-8"),
        raw_identifier.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:32]


def _get_redis_client(redis_url: str, timeout_seconds: float = 1.5) -> Any:
    from shared.config import ConfigurationError, validate_redis_url

    try:
        validated_url = validate_redis_url(
            redis_url,
            environment=os.environ.get("ENVIRONMENT", ""),
            require_explicit=False,
        )
    except ConfigurationError as exc:
        raise RateLimitBackendUnavailable(str(exc)) from exc
    try:
        import redis as redis_lib  # type: ignore

        return redis_lib.Redis.from_url(
            validated_url,
            decode_responses=True,
            socket_connect_timeout=timeout_seconds,
            socket_timeout=timeout_seconds,
        )
    except ImportError as exc:
        raise RateLimitBackendUnavailable("redis package is not installed") from exc


def extract_client_ip(request: Request) -> str:
    """
    Derive trustworthy client IP:
    - Uses direct peer (`request.client.host`) by default.
    - Trusts `X-Forwarded-For` ONLY if `request.client.host` is in `TRUSTED_PROXIES`.
    """
    client_ip = request.client.host if getattr(request, "client", None) else "127.0.0.1"
    trusted_proxies_raw = os.environ.get("TRUSTED_PROXIES", "")
    if trusted_proxies_raw:
        trusted_proxies = {p.strip() for p in trusted_proxies_raw.split(",") if p.strip()}
        if client_ip in trusted_proxies:
            forwarded_for = request.headers.get("X-Forwarded-For") if getattr(request, "headers", None) else None
            if forwarded_for:
                client_ip = forwarded_for.split(",")[0].strip()
    return client_ip or "127.0.0.1"


class DistributedRateLimiter:
    """
    Distributed Redis-backed sliding-window rate limiter with atomic Lua enforcement.

    In deployed environments (`REDIS_URL` set, or `ENVIRONMENT` in
    `local_dev`/`production`/`stage_g`), Redis is authoritative and security-sensitive
    limiters fail closed (HTTP 503) on Redis outage.
    In isolated unit tests without `REDIS_URL`, uses an in-memory deque unless a
    custom Redis client is injected.
    """

    def __init__(
        self,
        max_requests: int,
        window_seconds: int,
        scope: str = "default",
        *,
        fail_closed: bool = True,
        policy_key: str | None = None,
        redis_client: Any = None,
        key_prefix: str | None = None,
    ) -> None:
        self._default_max_requests = max_requests
        self._default_window_seconds = window_seconds
        self.scope = scope
        self.fail_closed = fail_closed
        self.policy_key = policy_key
        self._injected_redis = redis_client
        self._key_prefix = key_prefix or RATE_LIMIT_KEY_PREFIX
        self._history: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._cached_url: str | None = None
        self._cached_client: Any = None

    @property
    def max_requests(self) -> int:
        if self.policy_key and self.policy_key in RATE_LIMIT_POLICIES:
            return RATE_LIMIT_POLICIES[self.policy_key].max_requests
        return self._default_max_requests

    @property
    def window_seconds(self) -> int:
        if self.policy_key and self.policy_key in RATE_LIMIT_POLICIES:
            return RATE_LIMIT_POLICIES[self.policy_key].window_seconds
        return self._default_window_seconds

    def get_client_identifier(self, request: Request, user_id: str | None = None) -> str:
        """
        Derive logical client identifier:
        - Authenticated callers key on `user:<user_id>`.
        - Unauthenticated callers key on `ip:<client_ip>` (respecting TRUSTED_PROXIES only).
        """
        if user_id:
            return f"user:{user_id}"
        return f"ip:{extract_client_ip(request)}"

    def _build_redis_key(self, identifier: str) -> str:
        digest = _digest_identifier(f"{self.scope}:{identifier}")
        return f"{self._key_prefix}:{self.scope}:{digest}"

    def _resolve_redis_client(self) -> Any | None:
        if self._injected_redis is not None:
            return self._injected_redis

        redis_url = os.environ.get("REDIS_URL", "").strip()
        if not redis_url:
            env_name = os.environ.get("ENVIRONMENT", "").strip().lower()
            if env_name in ("local_dev", "production", "stage_g"):
                raise RateLimitBackendUnavailable("REDIS_URL is not configured in deployed environment")
            return None

        if self._cached_client is None or self._cached_url != redis_url:
            self._cached_client = _get_redis_client(redis_url)
            self._cached_url = redis_url
        return self._cached_client

    def _check_redis(self, client: Any, key: str, max_req: int, window_sec: int) -> tuple[bool, int]:
        now_ms = int(time.time() * 1000)
        window_ms = int(window_sec * 1000)
        member = f"{now_ms}:{uuid.uuid4().hex[:12]}"
        try:
            res = client.eval(_SLIDING_WINDOW_LUA, 1, key, now_ms, window_ms, max_req, member)
            allowed = int(res[0]) == 1
            retry_after = int(res[2]) if len(res) >= 3 else 1
            return allowed, max(1, retry_after) if not allowed else 0
        except Exception as exc:
            raise RateLimitBackendUnavailable(f"Redis rate-limit error: {type(exc).__name__}") from exc

    def _check_memory_for_unit_tests(self, identifier: str, max_req: int, window_sec: int) -> tuple[bool, int]:
        now = time.time()
        key = f"{self.scope}:{identifier}"
        with self._lock:
            queue = self._history[key]
            cutoff = now - window_sec
            while queue and queue[0] <= cutoff:
                queue.popleft()
            if len(queue) >= max_req:
                oldest = queue[0]
                retry_after = max(1, int(oldest + window_sec - now))
                return False, retry_after
            queue.append(now)
            return True, 0

    def _emit_rate_limit_audit(self, request: Request, identifier: str, retry_after: int, *, outcome: str = "denied") -> None:
        try:
            from shared.logging import audit_log

            actor = identifier.split(":", 1)[1] if identifier.startswith("user:") else None
            audit_log(
                "rate_limiter",
                "rate_limit_exceeded" if outcome == "denied" else "rate_limit_backend_unavailable",
                f"Rate limit {outcome} for scope={self.scope}",
                actor_id=actor,
                tenant_id=actor,
                resource_type="rate_limit",
                resource_id=self.scope,
                outcome=outcome,
                source_ip=extract_client_ip(request),
                extra={"scope": self.scope, "retry_after": retry_after},
            )
        except Exception:
            pass

    def check(
        self,
        request: Request,
        user_id: str | None = None,
        *,
        account_identifier: str | None = None,
    ) -> None:
        """
        Evaluate rate limit against the derived identifier (and optional account digest).
        Raises HTTP 429 with Retry-After on throttle, or HTTP 503 on Redis outage
        when `fail_closed=True`.
        """
        if os.environ.get("DISABLE_RATE_LIMITS", "false").lower() == "true":
            return

        identifiers = [self.get_client_identifier(request, user_id=user_id)]
        if account_identifier and account_identifier.strip():
            identifiers.append(f"acct:{account_identifier.strip().lower()}")

        max_req = self.max_requests
        window_sec = self.window_seconds

        try:
            client = self._resolve_redis_client()
        except RateLimitBackendUnavailable as exc:
            logger.error("Rate-limit backend unavailable (scope=%s): %s", self.scope, exc)
            if self.fail_closed:
                self._emit_rate_limit_audit(request, identifiers[0], 5, outcome="error")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Rate limiting service temporarily unavailable.",
                    headers={"Retry-After": "5"},
                )
            logger.warning("Explicit fail-open for low-risk scope=%s due to Redis outage", self.scope)
            return

        for ident in identifiers:
            if client is not None:
                redis_key = self._build_redis_key(ident)
                try:
                    allowed, retry_after = self._check_redis(client, redis_key, max_req, window_sec)
                except RateLimitBackendUnavailable as exc:
                    logger.error("Rate-limit Redis failure (scope=%s): %s", self.scope, exc)
                    if self.fail_closed:
                        self._emit_rate_limit_audit(request, ident, 5, outcome="error")
                        raise HTTPException(
                            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail="Rate limiting service temporarily unavailable.",
                            headers={"Retry-After": "5"},
                        )
                    logger.warning("Explicit fail-open for low-risk scope=%s due to Redis outage", self.scope)
                    return
            else:
                allowed, retry_after = self._check_memory_for_unit_tests(ident, max_req, window_sec)

            if not allowed:
                self._emit_rate_limit_audit(request, ident, retry_after, outcome="denied")
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Rate limit exceeded. Try again in {retry_after} seconds.",
                    headers={"Retry-After": str(retry_after)},
                )

    def reset(self, identifier: str | None = None) -> None:
        """Reset rate-limit state for testing or manual recovery."""
        with self._lock:
            if identifier is None:
                self._history.clear()
            else:
                self._history.pop(f"{self.scope}:{identifier}", None)

        try:
            client = self._injected_redis or (
                _get_redis_client(os.environ.get("REDIS_URL", "").strip())
                if os.environ.get("REDIS_URL", "").strip()
                else None
            )
            if client is not None:
                if identifier is not None:
                    client.delete(self._build_redis_key(identifier))
                else:
                    pattern = f"{self._key_prefix}:{self.scope}:*"
                    keys = list(client.scan_iter(match=pattern, count=200))
                    if keys:
                        client.delete(*keys)
        except Exception:
            pass
