"""
Durable Redis-backed job queue for ZKP proof generation (Phase 2A).

Design:
- PostgreSQL (zkp.proof_jobs) remains the authoritative source of truth.
- Redis delivers minimal job identifiers only (job_id, user_id, attempt, enqueued_at).
- Uses reliable LPUSH -> BLMOVE (to processing list) -> LREM acknowledgment.
- Tracks claim timestamps in :claims hash and routes malformed payloads to :dead_letter.
- Uses official `redis` client when installed, with a lightweight stdlib RESP2 TCP
  fallback for minimal environments; raises QueueUnavailableError when Redis is down.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse
from uuid import UUID

from shared.crypto.version_dispatch import (
    V1_PROTOCOL_VERSION,
    V2_PROTOCOL_VERSION,
    V2_SUPPORTED_DEPTHS,
    VersionDispatchError,
    validate_protocol_version,
)

logger = logging.getLogger(__name__)


class QueueUnavailableError(RuntimeError):
    """Raised when Redis cannot be reached or rejects queue operations."""


@dataclass(frozen=True)
class QueuedProofTask:
    job_id: UUID
    user_id: UUID
    attempt: int
    raw_payload: str
    enqueued_at: str = ""
    protocol_version: str = V1_PROTOCOL_VERSION
    depth_class: int | None = None


class _MinimalRespClient:
    """Minimal stdlib RESP2 TCP/TLS client used only when `redis-py` is not installed in non-prod."""

    def __init__(self, url: str, socket_timeout: float = 5.0) -> None:
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("redis", "rediss"):
            raise QueueUnavailableError(f"Unsupported Redis URL scheme: {scheme!r}")
        self._use_tls = scheme == "rediss"
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or 6379
        self._password = parsed.password
        self._db = int(parsed.path.lstrip("/") or 0) if parsed.path and parsed.path != "/" else 0
        self._timeout = socket_timeout

    def _encode(self, *args: Any) -> bytes:
        parts = [f"*{len(args)}\r\n".encode("utf-8")]
        for arg in args:
            b = str(arg).encode("utf-8")
            parts.append(f"${len(b)}\r\n".encode("utf-8") + b + b"\r\n")
        return b"".join(parts)

    def _read_line(self, f) -> bytes:
        line = f.readline()
        if not line:
            raise QueueUnavailableError("Redis connection closed unexpectedly")
        return line.rstrip(b"\r\n")

    def _read_resp(self, f) -> Any:
        line = self._read_line(f)
        prefix, body = line[:1], line[1:]
        if prefix == b"+":
            return body.decode("utf-8")
        if prefix == b"-":
            raise QueueUnavailableError(f"Redis error: {body.decode('utf-8', errors='replace')}")
        if prefix == b":":
            return int(body)
        if prefix == b"$":
            length = int(body)
            if length == -1:
                return None
            data = f.read(length)
            f.read(2)  # CRLF
            return data.decode("utf-8")
        if prefix == b"*":
            count = int(body)
            if count == -1:
                return None
            return [self._read_resp(f) for _ in range(count)]
        raise QueueUnavailableError(f"Unexpected RESP prefix: {prefix!r}")

    def execute(self, *args: Any, timeout: float | None = None) -> Any:
        to = timeout if timeout is not None else self._timeout
        try:
            raw_sock = socket.create_connection((self._host, self._port), timeout=to)
            try:
                raw_sock.settimeout(to)
                if self._use_tls:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = True
                    ctx.verify_mode = ssl.CERT_REQUIRED
                    sock = ctx.wrap_socket(raw_sock, server_hostname=self._host)
                else:
                    sock = raw_sock
                with sock:
                    sock.settimeout(to)
                    f = sock.makefile("rb")
                    if self._password:
                        sock.sendall(self._encode("AUTH", self._password))
                        self._read_resp(f)
                    if self._db:
                        sock.sendall(self._encode("SELECT", self._db))
                        self._read_resp(f)
                    sock.sendall(self._encode(*args))
                    return self._read_resp(f)
            except BaseException:
                raw_sock.close()
                raise
        except (OSError, ssl.SSLError) as exc:
            raise QueueUnavailableError(
                f"Redis unreachable at {self._host}:{self._port} ({type(exc).__name__})"
            ) from exc

    def ping(self) -> bool:
        return self.execute("PING") == "PONG"

    def lpush(self, key: str, value: str) -> int:
        return int(self.execute("LPUSH", key, value))

    def blmove(self, src: str, dst: str, timeout: int, src_dir: str = "RIGHT", dst_dir: str = "LEFT") -> str | None:
        return self.execute("BLMOVE", src, dst, src_dir, dst_dir, timeout, timeout=max(float(timeout) + 2.0, self._timeout))

    def lrem(self, key: str, count: int, value: str) -> int:
        return int(self.execute("LREM", key, count, value))

    def lrange(self, key: str, start: int, end: int) -> list[str]:
        res = self.execute("LRANGE", key, start, end)
        return list(res or [])

    def hset(self, key: str, field: str, value: str) -> int:
        return int(self.execute("HSET", key, field, value))

    def hget(self, key: str, field: str) -> str | None:
        return self.execute("HGET", key, field)

    def hdel(self, key: str, field: str) -> int:
        return int(self.execute("HDEL", key, field))

    def delete(self, *keys: str) -> int:
        return int(self.execute("DEL", *keys))


def get_redis_url() -> str:
    env_name = os.environ.get("ENVIRONMENT", "").strip().lower()
    raw = os.environ.get("REDIS_URL", "").strip()
    if not raw:
        if env_name in ("local_dev", "production", "stage_g"):
            raise QueueUnavailableError(
                "REDIS_URL must be explicitly configured when ENVIRONMENT is local_dev, production, or stage_g"
            )
        return "redis://127.0.0.1:6379/0"
    from shared.config import ConfigurationError, validate_redis_url

    try:
        return validate_redis_url(raw, environment=env_name, require_explicit=True)
    except ConfigurationError as exc:
        raise QueueUnavailableError(str(exc)) from exc


def get_queue_name() -> str:
    return os.environ.get("ZKP_QUEUE_NAME", "zkp:proof_jobs").strip() or "zkp:proof_jobs"


def get_max_job_retries() -> int:
    raw = os.environ.get("ZKP_MAX_JOB_RETRIES", "2").strip()
    try:
        val = int(raw)
    except ValueError:
        val = 2
    return max(0, min(val, 5))


def _payload_digest(raw_payload: str) -> str:
    return hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()[:24]


def _parse_task(raw: str) -> QueuedProofTask | None:
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None
        if "protocol_version" in data:
            protocol_version = validate_protocol_version(data["protocol_version"])
        else:
            protocol_version = V1_PROTOCOL_VERSION
        raw_attempt = data.get("attempt", 1)
        if isinstance(raw_attempt, bool):
            return None
        attempt = int(raw_attempt)
        if attempt < 1:
            return None
        raw_depth = data.get("depth_class")
        depth_class: int | None = None
        if protocol_version == V2_PROTOCOL_VERSION:
            if raw_depth is None or isinstance(raw_depth, bool) or not isinstance(raw_depth, int):
                return None
            if raw_depth not in V2_SUPPORTED_DEPTHS:
                return None
            depth_class = raw_depth
        elif raw_depth is not None:
            if isinstance(raw_depth, bool) or not isinstance(raw_depth, int):
                return None
            if raw_depth != 10:
                return None
            depth_class = raw_depth
        return QueuedProofTask(
            job_id=UUID(str(data["job_id"])),
            user_id=UUID(str(data["user_id"])),
            attempt=attempt,
            raw_payload=raw,
            enqueued_at=str(data.get("enqueued_at", "")),
            protocol_version=protocol_version,
            depth_class=depth_class,
        )
    except Exception:
        return None


class RedisJobQueue:
    """Reliable Redis queue storing only minimal proof job identifiers."""

    def __init__(
        self,
        redis_url: str | None = None,
        queue_name: str | None = None,
        client: Any = None,
    ) -> None:
        self.redis_url = redis_url or get_redis_url()
        self.queue_name = queue_name or get_queue_name()
        self.processing_queue_name = f"{self.queue_name}:processing"
        self.dead_letter_queue_name = f"{self.queue_name}:dead_letter"
        self.claims_hash_name = f"{self.queue_name}:claims"
        self._client = client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        env_name = os.environ.get("ENVIRONMENT", "").strip().lower()
        from shared.config import ConfigurationError, validate_redis_url

        try:
            validated_url = validate_redis_url(
                self.redis_url,
                environment=env_name,
                require_explicit=(env_name in ("local_dev", "production", "stage_g")),
            )
        except ConfigurationError as exc:
            raise QueueUnavailableError(str(exc)) from exc
        try:
            import redis  # type: ignore
            self._client = redis.Redis.from_url(
                validated_url,
                decode_responses=True,
                socket_connect_timeout=5,
                socket_timeout=10,
            )
        except ImportError as exc:
            if env_name in ("production", "stage_g"):
                raise QueueUnavailableError(
                    "redis-py package is required when ENVIRONMENT is production or stage_g"
                ) from exc
            logger.warning(
                "redis-py not installed; using minimal stdlib RESP client (non-production only)"
            )
            self._client = _MinimalRespClient(validated_url, socket_timeout=5.0)
        return self._client

    def ping(self) -> bool:
        try:
            return bool(self._get_client().ping())
        except QueueUnavailableError:
            raise
        except Exception as exc:
            raise QueueUnavailableError(f"Redis ping failed ({type(exc).__name__})") from exc

    def enqueue(
        self,
        job_id: UUID,
        user_id: UUID,
        *,
        attempt: int = 1,
        protocol_version: str = V1_PROTOCOL_VERSION,
        depth_class: int | None = None,
    ) -> str:
        version = validate_protocol_version(protocol_version)
        if version == V2_PROTOCOL_VERSION:
            if depth_class is None or isinstance(depth_class, bool) or not isinstance(depth_class, int):
                raise VersionDispatchError(
                    f"V2 requires an explicit integer depth_class in {list(V2_SUPPORTED_DEPTHS)}"
                )
            if depth_class not in V2_SUPPORTED_DEPTHS:
                raise VersionDispatchError(
                    f"Unsupported V2 depth_class: {depth_class!r}. Supported: {list(V2_SUPPORTED_DEPTHS)}"
                )
        elif depth_class is not None:
            if isinstance(depth_class, bool) or not isinstance(depth_class, int):
                raise VersionDispatchError("depth_class must be an integer")
            if depth_class != 10:
                raise VersionDispatchError(
                    f"V1 only supports fixed depth_class=10, got {depth_class!r}"
                )
        body: dict[str, Any] = {
            "job_id": str(job_id),
            "user_id": str(user_id),
            "attempt": int(attempt),
            "protocol_version": version,
            "enqueued_at": datetime.now(timezone.utc).isoformat(),
        }
        if depth_class is not None:
            body["depth_class"] = depth_class
        payload = json.dumps(body, separators=(",", ":"))
        try:
            self._get_client().lpush(self.queue_name, payload)
            return payload
        except QueueUnavailableError:
            raise
        except Exception as exc:
            raise QueueUnavailableError(f"Failed to enqueue job {job_id}: {exc}") from exc

    def move_to_dead_letter(self, raw_payload: str) -> None:
        """Move malformed payload out of processing list into dead-letter list."""
        try:
            client = self._get_client()
            client.lpush(self.dead_letter_queue_name, raw_payload)
            client.lrem(self.processing_queue_name, 1, raw_payload)
            client.hdel(self.claims_hash_name, _payload_digest(raw_payload))
        except QueueUnavailableError:
            raise
        except Exception as exc:
            raise QueueUnavailableError(f"Failed to move payload to dead-letter queue: {exc}") from exc

    def dequeue(self, timeout_seconds: int = 5) -> QueuedProofTask | None:
        try:
            client = self._get_client()
            raw = client.blmove(
                self.queue_name,
                self.processing_queue_name,
                timeout_seconds,
                "RIGHT",
                "LEFT",
            )
        except QueueUnavailableError:
            raise
        except Exception as exc:
            raise QueueUnavailableError(f"Failed to dequeue proof job: {exc}") from exc

        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")

        task = _parse_task(raw)
        if task is None:
            logger.error("Malformed proof queue payload moved to %s", self.dead_letter_queue_name)
            self.move_to_dead_letter(raw)
            return None

        try:
            client.hset(
                self.claims_hash_name,
                _payload_digest(raw),
                datetime.now(timezone.utc).isoformat(),
            )
        except Exception as exc:
            logger.warning("Failed to record claim timestamp for job %s: %s", task.job_id, exc)
        return task

    def ack(self, raw_payload: str) -> None:
        try:
            client = self._get_client()
            client.lrem(self.processing_queue_name, 1, raw_payload)
            client.hdel(self.claims_hash_name, _payload_digest(raw_payload))
        except QueueUnavailableError:
            raise
        except Exception as exc:
            raise QueueUnavailableError(f"Failed to acknowledge proof job: {exc}") from exc

    def requeue_from_processing(self, task: QueuedProofTask, *, next_attempt: int) -> str:
        """Enqueue next attempt preserving validated protocol metadata, then ack prior payload."""
        version = validate_protocol_version(task.protocol_version)
        depth_class = task.depth_class
        if task.raw_payload:
            canonical_task = _parse_task(task.raw_payload)
            if canonical_task is None:
                raise VersionDispatchError("Cannot requeue malformed or invalid processing payload")
            if (
                canonical_task.job_id != task.job_id
                or canonical_task.user_id != task.user_id
                or canonical_task.protocol_version != version
                or canonical_task.depth_class != depth_class
            ):
                raise VersionDispatchError(
                    "Retry task metadata does not match canonical processing payload"
                )
        if version == V2_PROTOCOL_VERSION and depth_class is None:
            raise VersionDispatchError(
                f"V2 retry requires an explicit depth_class in {list(V2_SUPPORTED_DEPTHS)}"
            )
        new_payload = self.enqueue(
            task.job_id,
            task.user_id,
            attempt=next_attempt,
            protocol_version=version,
            depth_class=depth_class,
        )
        self.ack(task.raw_payload)
        return new_payload

    def list_processing_entries(self) -> list[tuple[str, QueuedProofTask | None, float | None]]:
        """Return (raw_payload, parsed_task_or_None, claim_age_seconds_or_None) for processing list."""
        try:
            client = self._get_client()
            items = list(client.lrange(self.processing_queue_name, 0, -1) or [])
        except QueueUnavailableError:
            raise
        except Exception as exc:
            raise QueueUnavailableError(f"Failed to inspect processing queue: {exc}") from exc

        now = datetime.now(timezone.utc)
        entries: list[tuple[str, QueuedProofTask | None, float | None]] = []
        for raw in items:
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", errors="replace")
            task = _parse_task(raw)
            age: float | None = None
            try:
                ts_raw = client.hget(self.claims_hash_name, _payload_digest(raw))
                if isinstance(ts_raw, bytes):
                    ts_raw = ts_raw.decode("utf-8")
                if ts_raw:
                    dt = datetime.fromisoformat(ts_raw)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    age = max(0.0, (now - dt).total_seconds())
                elif task and task.enqueued_at:
                    dt = datetime.fromisoformat(task.enqueued_at)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    age = max(0.0, (now - dt).total_seconds())
            except Exception:
                age = None
            entries.append((raw, task, age))
        return entries

    def list_pending_job_ids(self) -> set[str]:
        """Return job IDs currently buffered in main or processing Redis lists."""
        try:
            client = self._get_client()
            items = list(client.lrange(self.queue_name, 0, -1) or []) + list(
                client.lrange(self.processing_queue_name, 0, -1) or []
            )
        except QueueUnavailableError:
            raise
        except Exception as exc:
            raise QueueUnavailableError(f"Failed to inspect Redis queue: {exc}") from exc

        ids: set[str] = set()
        for raw in items:
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", errors="replace")
            task = _parse_task(raw)
            if task is not None:
                ids.add(str(task.job_id))
        return ids


def get_job_queue() -> RedisJobQueue:
    """Factory returning the configured RedisJobQueue instance."""
    return RedisJobQueue()
