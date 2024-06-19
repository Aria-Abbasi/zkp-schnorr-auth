"""Fixed-window rate limiting across the memory and Redis backends."""

from __future__ import annotations

import time

import fakeredis
import pytest

from zkp_auth.clock import ManualClock
from zkp_auth.rate_limit import InMemoryRateLimiter, RedisRateLimiter


def test_memory_limiter_allows_then_blocks() -> None:
    clock = ManualClock()
    limiter = InMemoryRateLimiter(clock)
    first = limiter.hit("verify:alice", 2, 60.0)
    second = limiter.hit("verify:alice", 2, 60.0)
    third = limiter.hit("verify:alice", 2, 60.0)
    assert first.allowed and first.remaining == 1
    assert second.allowed and second.remaining == 0
    assert third.allowed is False
    assert third.retry_after == pytest.approx(60.0)
    assert third.reset_at == pytest.approx(clock.now() + 60.0)


def test_memory_limiter_resets_after_the_window() -> None:
    clock = ManualClock()
    limiter = InMemoryRateLimiter(clock)
    assert limiter.hit("challenge:1.2.3.4", 1, 30.0).allowed
    assert limiter.hit("challenge:1.2.3.4", 1, 30.0).allowed is False
    clock.advance(30.1)
    decision = limiter.hit("challenge:1.2.3.4", 1, 30.0)
    assert decision.allowed is True
    assert decision.remaining == 0


def test_memory_limiter_isolates_keys() -> None:
    limiter = InMemoryRateLimiter(ManualClock())
    assert limiter.hit("register:a", 1, 60.0).allowed
    assert limiter.hit("register:b", 1, 60.0).allowed
    assert limiter.hit("challenge:a", 1, 60.0).allowed


def test_limiter_rejects_invalid_configuration() -> None:
    limiter = InMemoryRateLimiter(ManualClock())
    with pytest.raises(ValueError):
        limiter.hit("k", 0, 60.0)
    with pytest.raises(ValueError):
        limiter.hit("k", 1, 0.0)
    assert limiter.ping() is True
    assert limiter.backend_name == "memory"


def test_redis_limiter_blocks_and_reports_retry_after() -> None:
    client = fakeredis.FakeStrictRedis()
    limiter = RedisRateLimiter(client, ManualClock())
    assert limiter.hit("verify:alice", 2, 60.0).allowed
    assert limiter.hit("verify:alice", 2, 60.0).allowed
    blocked = limiter.hit("verify:alice", 2, 60.0)
    assert blocked.allowed is False
    assert 0 < blocked.retry_after <= 60.0
    assert blocked.remaining == 0
    assert limiter.ping() is True
    assert limiter.backend_name == "redis"


def test_redis_limiter_window_expires() -> None:
    client = fakeredis.FakeStrictRedis()
    limiter = RedisRateLimiter(client, ManualClock())
    assert limiter.hit("challenge:ip", 1, 60.0).allowed
    assert limiter.hit("challenge:ip", 1, 60.0).allowed is False
    client.pexpire("zkp:ratelimit:challenge:ip", 10)
    time.sleep(0.05)
    assert limiter.hit("challenge:ip", 1, 60.0).allowed is True
