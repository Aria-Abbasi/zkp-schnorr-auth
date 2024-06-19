"""Nonce issuance, atomic consumption, replay detection and expiry."""

from __future__ import annotations

import threading
import time

import fakeredis
import pytest

from zkp_auth.clock import ManualClock, to_iso
from zkp_auth.nonce_store import (
    InMemoryNonceStore,
    NonceCollisionError,
    RedisNonceStore,
    build_nonce_store,
    nonce_key,
)

NONCE = bytes(range(32))
CONTEXT = "zkp-schnorr-auth/v1:test:alice"
ISSUED_AT = to_iso(1_700_000_000.0)


def _redis_store() -> tuple[RedisNonceStore, fakeredis.FakeStrictRedis]:
    client = fakeredis.FakeStrictRedis()
    return RedisNonceStore(client), client


def test_in_memory_nonce_is_single_use() -> None:
    clock = ManualClock()
    store = InMemoryNonceStore(clock)
    store.issue(NONCE, "alice", CONTEXT, 30.0, ISSUED_AT)
    first = store.consume(NONCE)
    assert first.ok is True
    assert first.payload is not None
    assert first.payload.username == "alice"
    assert first.payload.context == CONTEXT
    second = store.consume(NONCE)
    assert second.payload is None
    assert second.reason == "replayed"


def test_in_memory_nonce_expires_on_the_clock() -> None:
    clock = ManualClock()
    store = InMemoryNonceStore(clock)
    store.issue(NONCE, "alice", CONTEXT, 30.0, ISSUED_AT)
    assert store.ttl_seconds(NONCE) == pytest.approx(30.0)
    clock.advance(30.5)
    assert store.ttl_seconds(NONCE) is None
    result = store.consume(NONCE)
    assert result.reason == "not_found"
    assert result.payload is None


def test_unknown_nonce_is_not_found() -> None:
    store = InMemoryNonceStore(ManualClock())
    assert store.consume(b"\x09" * 32).reason == "not_found"


def test_nonce_collisions_are_refused() -> None:
    store = InMemoryNonceStore(ManualClock())
    store.issue(NONCE, "alice", CONTEXT, 30.0, ISSUED_AT)
    with pytest.raises(NonceCollisionError):
        store.issue(NONCE, "bob", CONTEXT, 30.0, ISSUED_AT)
    with pytest.raises(ValueError):
        store.issue(b"short", "bob", CONTEXT, 30.0, ISSUED_AT)


def test_concurrent_consumption_has_exactly_one_winner() -> None:
    store = InMemoryNonceStore(ManualClock())
    store.issue(NONCE, "alice", CONTEXT, 30.0, ISSUED_AT)
    results: list[str] = []
    lock = threading.Lock()

    def consume() -> None:
        outcome = store.consume(NONCE)
        with lock:
            results.append(outcome.reason)

    threads = [threading.Thread(target=consume) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count("ok") == 1
    assert results.count("replayed") == 7


def test_redis_nonce_uses_getdel_and_marks_replay() -> None:
    store, client = _redis_store()
    store.issue(NONCE, "alice", CONTEXT, 30.0, ISSUED_AT)
    ttl = client.pttl(nonce_key(NONCE))
    assert 0 < ttl <= 30_000
    assert store.consume(NONCE).payload is not None
    assert client.exists(nonce_key(NONCE)) == 0
    replay = store.consume(NONCE)
    assert replay.reason == "replayed"
    assert replay.payload is None


def test_redis_nonce_expires_with_redis_ttl() -> None:
    store, client = _redis_store()
    store.issue(NONCE, "alice", CONTEXT, 30.0, ISSUED_AT)
    client.pexpire(nonce_key(NONCE), 10)
    time.sleep(0.05)
    assert store.ttl_seconds(NONCE) is None
    assert store.consume(NONCE).reason == "not_found"


def test_redis_nonce_collisions_and_health() -> None:
    store, _ = _redis_store()
    store.issue(NONCE, "alice", CONTEXT, 30.0, ISSUED_AT)
    with pytest.raises(NonceCollisionError):
        store.issue(NONCE, "alice", CONTEXT, 30.0, ISSUED_AT)
    assert store.ping() is True
    assert store.backend_name == "redis"


def test_build_nonce_store_selects_backend() -> None:
    class FakeSettings:
        redis_url = None

    clock = ManualClock()
    assert build_nonce_store(FakeSettings(), clock).backend_name == "memory"
    client = fakeredis.FakeStrictRedis()
    assert build_nonce_store(FakeSettings(), clock, client=client).backend_name == "redis"
