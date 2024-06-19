"""API hardening: rate limits, revocation, token expiry, headers and errors."""

from __future__ import annotations

from dataclasses import replace

from httpx import ASGITransport, AsyncClient

from tests.support import authenticate, identity, register, request_challenge
from zkp_auth.api.app import create_app
from zkp_auth.crypto.group import G, Q, encode_hex
from zkp_auth.nonce_store import InMemoryNonceStore
from zkp_auth.rate_limit import InMemoryRateLimiter


async def _token(client: AsyncClient, username: str = "alice") -> str:
    _, _, _, result = await authenticate(client, username)
    assert result["response"].status_code == 200, result["response"].text
    return result["response"].json()["access_token"]


async def test_rate_limit_blocks_abusive_verification(settings, clock) -> None:
    limited = replace(settings, rate_limit_verify=2)
    app = create_app(
        limited,
        clock=clock,
        nonce_store=InMemoryNonceStore(clock),
        rate_limiter=InMemoryRateLimiter(clock),
    )
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        _, public_key = identity("alice")
        await register(client, "alice", public_key)
        payload = {
            "username": "alice",
            "commitment": encode_hex(G),
            "response": encode_hex(1),
            "nonce": "ab" * 32,
        }
        first = await client.post("/api/v1/auth/verify", json=payload)
        second = await client.post("/api/v1/auth/verify", json=payload)
        third = await client.post("/api/v1/auth/verify", json=payload)
        assert first.status_code == 401
        assert second.status_code == 401
        assert third.status_code == 429
        error = third.json()["error"]
        assert error["code"] == "rate_limited"
        assert error["details"]["scope"] == "verify"
        assert int(third.headers["retry-after"]) >= 1


async def test_logout_revokes_the_session(client: AsyncClient) -> None:
    token = await _token(client)
    headers = {"Authorization": f"Bearer {token}"}
    logout = await client.post("/api/v1/auth/logout", headers=headers)
    assert logout.status_code == 200
    body = logout.json()
    assert body["revoked"] is True
    assert body["session_id"]
    after = await client.get("/api/v1/auth/me", headers=headers)
    assert after.status_code == 401
    assert after.json()["error"]["code"] == "session_revoked"
    second = await client.post("/api/v1/auth/logout", headers=headers)
    assert second.status_code == 401


async def test_sessions_listing_shows_the_current_session(client: AsyncClient) -> None:
    token = await _token(client)
    headers = {"Authorization": f"Bearer {token}"}
    response = await client.get("/api/v1/auth/sessions", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 1
    session = body["sessions"][0]
    assert session["current"] is True
    assert session["revoked_at"] is None
    assert session["client_ip"] == "127.0.0.1"
    assert session["user_agent"]
    assert len(session["id"]) >= 24


async def test_expired_access_token_is_rejected(client: AsyncClient, clock) -> None:
    token = await _token(client)
    clock.advance(301)
    response = await client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "token_expired"
    assert response.headers["www-authenticate"].startswith("Bearer")


async def test_missing_and_malformed_authorization_headers(client: AsyncClient) -> None:
    missing = await client.get("/api/v1/auth/me")
    assert missing.status_code == 401
    assert missing.json()["error"]["code"] == "missing_token"
    malformed = await client.get(
        "/api/v1/auth/me", headers={"Authorization": "Basic abc"}
    )
    assert malformed.status_code == 401
    assert malformed.json()["error"]["code"] == "invalid_authorization_header"
    empty = await client.get("/api/v1/auth/me", headers={"Authorization": "Bearer "})
    assert empty.status_code == 401
    assert empty.json()["error"]["code"] == "invalid_authorization_header"


async def test_security_headers_are_present(client: AsyncClient) -> None:
    response = await client.get("/healthz")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert response.headers["x-request-id"]


async def test_request_id_is_echoed_or_replaced(client: AsyncClient) -> None:
    echoed = await client.get("/healthz", headers={"X-Request-ID": "trace-123abc"})
    assert echoed.headers["x-request-id"] == "trace-123abc"
    replaced = await client.get("/healthz", headers={"X-Request-ID": "bad id with spaces"})
    assert replaced.headers["x-request-id"] != "bad id with spaces"
    assert len(replaced.headers["x-request-id"]) == 32


async def test_error_payload_contains_request_id(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/auth/logout",
        headers={"X-Request-ID": "trace-err-1"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["request_id"] == "trace-err-1"


async def test_health_readiness_and_service_metadata(client: AsyncClient) -> None:
    health = await client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["version"] == "1.0.0"
    ready = await client.get("/readyz")
    assert ready.status_code == 200
    body = ready.json()
    assert body["status"] == "ready"
    assert body["checks"]["database"] == "ok"
    assert body["backends"]["nonce_store"] == "memory"
    root = await client.get("/")
    assert root.status_code == 200
    assert root.json()["protocol"] == "zkp-schnorr-auth/v1"


async def test_invalid_commitment_and_response_are_rejected(client: AsyncClient) -> None:
    _, public_key = identity("alice")
    await register(client, "alice", public_key)
    challenge = (await request_challenge(client, "alice")).json()
    invalid_commitment = await client.post(
        "/api/v1/auth/verify",
        json={
            "username": "alice",
            "commitment": encode_hex(1),
            "response": encode_hex(1),
            "nonce": challenge["nonce"],
        },
    )
    assert invalid_commitment.status_code == 400
    assert invalid_commitment.json()["error"]["code"] == "invalid_commitment"
    invalid_response = await client.post(
        "/api/v1/auth/verify",
        json={
            "username": "alice",
            "commitment": encode_hex(G),
            "response": encode_hex(Q),
            "nonce": challenge["nonce"],
        },
    )
    assert invalid_response.status_code == 400
    assert invalid_response.json()["error"]["code"] == "invalid_response"


async def test_unknown_routes_and_methods_are_structured(client: AsyncClient) -> None:
    missing = await client.get("/api/v1/does-not-exist")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"
    wrong_method = await client.get("/api/v1/auth/register")
    assert wrong_method.status_code == 405
    assert wrong_method.json()["error"]["code"] == "method_not_allowed"


async def test_cors_preflight_allows_configured_origin(client: AsyncClient) -> None:
    response = await client.options(
        "/api/v1/auth/challenge",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "POST" in response.headers["access-control-allow-methods"]


async def test_group_endpoint_matches_the_python_constants(client: AsyncClient) -> None:
    response = await client.get("/api/v1/protocol/group")
    assert response.status_code == 200
    body = response.json()
    assert len(body["p"]) == 512
    assert len(body["q"]) == 512
    assert body["g"].endswith("02")
    assert body["nonce_bytes"] == 32
    assert body["hash"] == "SHA-256"
