"""Fixed-window rate limiting for registration and authentication endpoints."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from typing import Any, Protocol

from .clock import Clock, SystemClock, to_iso

logger = logging.getLogger("zkp_auth.rate_limit")

RATE_LIMIT_PREFIX = "zkp:ratelimit:"


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after: float
    reset_at: float


class RateLimiter(Protocol):
    backend_name: str

    def hit(self, key: str, limit: int, window_seconds: float) -> RateLimitDecision: ...

    def ping(self) -> bool: ...


class InMemoryRateLimiter:
    """Fixed-window counters guarded by a lock; clock is injectable."""

    backend_name = "memory"

    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()
        self._counters: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_seconds: float) -> RateLimitDecision:
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        now = self._clock.now()
        with self._lock:
            count, reset_at = self._counters.get(key, (0, 0.0))
            if reset_at <= now:
                count = 0
                reset_at = now + float(window_seconds)
            count += 1
            self._counters[key] = (count, reset_at)
            if len(self._counters) > 50_000:
                self._prune_locked(now)
        allowed = count <= limit
        return RateLimitDecision(
            allowed=allowed,
            limit=limit,
            remaining=max(0, limit - count),
            retry_after=0.0 if allowed else max(0.0, reset_at - now),
            reset_at=reset_at,
        )

    def _prune_locked(self, now: float) -> None:
        for key in [key for key, (_, reset_at) in self._counters.items() if reset_at <= now]:
            self._counters.pop(key, None)

    def ping(self) -> bool:
        return True


class RedisRateLimiter:
    """Fixed-window counters in Redis, safe across API replicas."""

    backend_name = "redis"

    def __init__(self, client: Any, clock: Clock | None = None) -> None:
        self._client = client
        self._clock = clock or SystemClock()

    def hit(self, key: str, limit: int, window_seconds: float) -> RateLimitDecision:
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        namespaced = f"{RATE_LIMIT_PREFIX}{key}"
        window_ms = max(1, int(window_seconds * 1000))
        pipeline = self._client.pipeline()
        pipeline.incr(namespaced)
        pipeline.pttl(namespaced)
        count, pttl = pipeline.execute()
        count = int(count)
        pttl = int(pttl) if pttl is not None else -1
        if pttl < 0:
            self._client.pexpire(namespaced, window_ms)
            pttl = window_ms
        allowed = count <= limit
        return RateLimitDecision(
            allowed=allowed,
            limit=limit,
            remaining=max(0, limit - count),
            retry_after=0.0 if allowed else max(0.0, pttl / 1000.0),
            reset_at=self._clock.now() + pttl / 1000.0,
        )

    def ping(self) -> bool:
        try:
            return bool(self._client.ping())
        except Exception:
            return False


def build_rate_limiter(settings: Any, clock: Clock | None = None) -> RateLimiter:
    """Create a Redis limiter when reachable, otherwise an in-process limiter."""

    active_clock = clock or SystemClock()
    redis_url = getattr(settings, "redis_url", None)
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
            return RedisRateLimiter(connection, active_clock)
        except Exception as exc:
            logger.warning(
                "redis_unavailable_using_memory_rate_limiter",
                extra={"reason": type(exc).__name__, "at": to_iso(active_clock.now())},
            )
    return InMemoryRateLimiter(active_clock)


__all__ = [
    "InMemoryRateLimiter",
    "RateLimitDecision",
    "RateLimiter",
    "RedisRateLimiter",
    "build_rate_limiter",
]
