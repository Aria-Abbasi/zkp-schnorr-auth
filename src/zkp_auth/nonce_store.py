"""Single-use challenge nonces backed by Redis GETDEL or an in-process store.

A nonce is a 32-byte random value with a short TTL. Consumption is atomic:
Redis GETDEL hands the payload to exactly one caller, and the in-memory store
performs the pop under a lock. A short-lived "used" marker lets the API
distinguish a replay from a nonce that was never issued or already expired.
"""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass
from typing import Any, Protocol

from .clock import Clock, SystemClock, to_iso

logger = logging.getLogger("zkp_auth.nonce_store")

NONCE_PREFIX = "zkp:nonce:"
USED_PREFIX = "zkp:nonce-used:"
DEFAULT_USED_TTL_SECONDS = 300.0


def nonce_key(nonce: bytes) -> str:
    return f"{NONCE_PREFIX}{nonce.hex()}"


def used_nonce_key(nonce: bytes) -> str:
    return f"{USED_PREFIX}{nonce.hex()}"


@dataclass(frozen=True, slots=True)
class NoncePayload:
    """Server-side binding between a nonce, a username and its context string."""

    username: str
    context: str
    issued_at: str


@dataclass(frozen=True, slots=True)
class ConsumeResult:
    """Result of an atomic consume: payload on success, reason on failure."""

    payload: NoncePayload | None
    reason: str

    @property
    def ok(self) -> bool:
        return self.payload is not None and self.reason == "ok"


class NonceCollisionError(RuntimeError):
    """Raised when a freshly generated nonce already exists in the store."""


class NonceStore(Protocol):
    backend_name: str

    def issue(
        self, nonce: bytes, username: str, context: str, ttl_seconds: float, issued_at: str
    ) -> None: ...

    def consume(self, nonce: bytes) -> ConsumeResult: ...

    def ttl_seconds(self, nonce: bytes) -> float | None: ...

    def ping(self) -> bool: ...


class InMemoryNonceStore:
    """Single-process store with an injectable clock (test and dev backend)."""

    backend_name = "memory"

    def __init__(
        self,
        clock: Clock | None = None,
        used_ttl_seconds: float = DEFAULT_USED_TTL_SECONDS,
        max_entries: int = 100_000,
    ) -> None:
        self._clock = clock or SystemClock()
        self._used_ttl = max(1.0, float(used_ttl_seconds))
        self._max_entries = max(1, int(max_entries))
        self._entries: dict[str, tuple[NoncePayload, float]] = {}
        self._used: dict[str, float] = {}
        self._lock = threading.Lock()

    def issue(
        self, nonce: bytes, username: str, context: str, ttl_seconds: float, issued_at: str
    ) -> None:
        if len(nonce) != 32:
            raise ValueError("nonce must be exactly 32 bytes")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        key = nonce.hex()
        payload = NoncePayload(username=username, context=context, issued_at=issued_at)
        now = self._clock.now()
        with self._lock:
            self._prune_locked(now)
            existing = self._entries.get(key)
            if existing is not None and existing[1] > now:
                raise NonceCollisionError("nonce collision detected")
            self._entries[key] = (payload, now + float(ttl_seconds))
            if len(self._entries) > self._max_entries:
                self._evict_oldest_locked()

    def consume(self, nonce: bytes) -> ConsumeResult:
        if len(nonce) != 32:
            raise ValueError("nonce must be exactly 32 bytes")
        key = nonce.hex()
        now = self._clock.now()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.pop(key, None)
            if entry is not None:
                payload, expires_at = entry
                if expires_at > now:
                    self._used[key] = now + self._used_ttl
                    return ConsumeResult(payload, "ok")
                return ConsumeResult(None, "not_found")
            used_until = self._used.get(key)
            if used_until is not None:
                if used_until > now:
                    return ConsumeResult(None, "replayed")
                self._used.pop(key, None)
            return ConsumeResult(None, "not_found")

    def ttl_seconds(self, nonce: bytes) -> float | None:
        key = nonce.hex()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            remaining = entry[1] - self._clock.now()
            return remaining if remaining > 0 else None

    def ping(self) -> bool:
        return True

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    def _prune_locked(self, now: float) -> None:
        for key in [key for key, (_, expiry) in self._entries.items() if expiry <= now]:
            self._entries.pop(key, None)
        for key in [key for key, expiry in self._used.items() if expiry <= now]:
            self._used.pop(key, None)

    def _evict_oldest_locked(self) -> None:
        overflow = len(self._entries) - self._max_entries
        for key, _ in sorted(self._entries.items(), key=lambda item: item[1][1])[:overflow]:
            self._entries.pop(key, None)


class RedisNonceStore:
    """Redis-backed store using atomic GETDEL and millisecond TTLs."""

    backend_name = "redis"

    def __init__(self, client: Any, used_ttl_seconds: float = DEFAULT_USED_TTL_SECONDS) -> None:
        self._client = client
        self._used_ttl = max(1, int(used_ttl_seconds))

    def issue(
        self, nonce: bytes, username: str, context: str, ttl_seconds: float, issued_at: str
    ) -> None:
        if len(nonce) != 32:
            raise ValueError("nonce must be exactly 32 bytes")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        payload = json.dumps(
            {"username": username, "context": context, "issued_at": issued_at},
            sort_keys=True,
            separators=(",", ":"),
        )
        stored = self._client.set(
            nonce_key(nonce), payload, nx=True, px=max(1, int(ttl_seconds * 1000))
        )
        if not stored:
            raise NonceCollisionError("nonce collision detected")

    def consume(self, nonce: bytes) -> ConsumeResult:
        if len(nonce) != 32:
            raise ValueError("nonce must be exactly 32 bytes")
        raw = self._client.getdel(nonce_key(nonce))
        if raw is not None:
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            try:
                data = json.loads(raw)
                payload = NoncePayload(
                    username=str(data["username"]),
                    context=str(data["context"]),
                    issued_at=str(data["issued_at"]),
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise RuntimeError("corrupt nonce payload in Redis") from exc
            self._client.set(used_nonce_key(nonce), "1", ex=self._used_ttl, nx=True)
            return ConsumeResult(payload, "ok")
        if self._client.exists(used_nonce_key(nonce)):
            return ConsumeResult(None, "replayed")
        return ConsumeResult(None, "not_found")

    def ttl_seconds(self, nonce: bytes) -> float | None:
        pttl = self._client.pttl(nonce_key(nonce))
        if pttl is None or int(pttl) < 0:
            return None
        return int(pttl) / 1000.0

    def ping(self) -> bool:
        try:
            return bool(self._client.ping())
        except Exception:
            return False


def build_nonce_store(
    settings: Any, clock: Clock | None = None, *, client: Any | None = None
) -> NonceStore:
    """Create a Redis store when reachable, otherwise fall back to memory."""

    active_clock = clock or SystemClock()
    redis_url = getattr(settings, "redis_url", None)
    if client is not None:
        return RedisNonceStore(client)
    if redis_url:
        try:
            import redis

            connection = redis.Redis.from_url(
                redis_url,
                socket_connect_timeout=2.0,
                socket_timeout=2.0,
                decode_responses=True,
            )
            connection.ping()
            return RedisNonceStore(connection)
        except Exception as exc:
            logger.warning(
                "redis_unavailable_using_memory_nonce_store",
                extra={"reason": type(exc).__name__, "at": to_iso(active_clock.now())},
            )
    return InMemoryNonceStore(active_clock)


__all__ = [
    "ConsumeResult",
    "DEFAULT_USED_TTL_SECONDS",
    "InMemoryNonceStore",
    "NonceCollisionError",
    "NoncePayload",
    "NonceStore",
    "RedisNonceStore",
    "build_nonce_store",
    "nonce_key",
    "used_nonce_key",
]
