"""Shared fixtures: deterministic clock, temp SQLite, ASGI client and helpers."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import pytest  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402

from zkp_auth.api.app import create_app  # noqa: E402
from zkp_auth.clock import ManualClock  # noqa: E402
from zkp_auth.config import Settings  # noqa: E402
from zkp_auth.nonce_store import InMemoryNonceStore  # noqa: E402
from zkp_auth.rate_limit import InMemoryRateLimiter  # noqa: E402

TEST_SECRET = "unit-test-signing-key-0123456789abcdef"
BASE_TIME = 1_700_000_000.0


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock(BASE_TIME)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        app_env="test",
        database_path=tmp_path / "auth.db",
        jwt_secret=TEST_SECRET,
        jwt_issuer="zkp-schnorr-auth-test",
        jwt_audience="zkp-schnorr-auth-test-web",
        nonce_ttl_seconds=30.0,
        jwt_ttl_seconds=300,
        rate_limit_window_seconds=60.0,
        rate_limit_register=20,
        rate_limit_challenge=50,
        rate_limit_verify=50,
        log_level="WARNING",
        log_format="console",
    )


@pytest.fixture
def nonce_store(clock: ManualClock) -> InMemoryNonceStore:
    return InMemoryNonceStore(clock)


@pytest.fixture
def rate_limiter(clock: ManualClock) -> InMemoryRateLimiter:
    return InMemoryRateLimiter(clock)


@pytest.fixture
def app(settings: Settings, clock: ManualClock, nonce_store: InMemoryNonceStore, rate_limiter: InMemoryRateLimiter):
    return create_app(
        settings,
        clock=clock,
        nonce_store=nonce_store,
        rate_limiter=rate_limiter,
    )


@pytest.fixture
async def client(app):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        yield async_client
