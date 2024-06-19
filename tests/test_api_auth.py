"""End-to-end authentication flows and the mandatory proof-rejection scenarios."""

from __future__ import annotations

import hashlib

import pytest
from httpx import AsyncClient

from tests.support import (
    authenticate,
    identity,
    register,
    request_challenge,
    sign,
    tamper_commitment,
    tamper_response,
    verify_payload,
)
from zkp_auth.crypto import schnorr
from zkp_auth.crypto.group import G, P, encode_hex, encode_int
from zkp_auth.crypto.jwt import decode_token

VERIFY_URL = "/api/v1/auth/verify"


def fingerprint(public_key: int) -> str:
    return hashlib.sha256(encode_int(public_key)).hexdigest()[:32]


async def test_registration_stores_only_the_public_key(client: AsyncClient) -> None:
    _, public_key = identity("alice")
    response = await register(client, "alice", public_key)
    assert response.status_code == 201
    body = response.json()
    assert body["username"] == "alice"
    assert body["fingerprint"] == fingerprint(public_key)
    assert body["login_count"] == 0
    assert body["last_login_at"] is None
    assert "public_key" not in body
    assert "private_key" not in body


async def test_challenge_issues_fresh_single_use_nonces(client: AsyncClient) -> None:
    _, public_key = identity("alice")
    await register(client, "alice", public_key)
    first = await request_challenge(client, "alice")
    second = await request_challenge(client, "alice")
    assert first.status_code == 200
    body = first.json()
    assert len(body["nonce"]) == 64
    assert first.json()["nonce"] != second.json()["nonce"]
    assert body["fingerprint"] == fingerprint(public_key)
    assert body["expires_in"] == 30.0
    assert body["context"].startswith("zkp-schnorr-auth/v1:")
    assert body["group"]["id"] == "rfc3526-group14-2048"
    assert int(body["group"]["p"], 16) == P


async def test_valid_proof_issues_a_verifiable_token(
    client: AsyncClient, clock, settings
) -> None:
    _, public_key, _, result = await authenticate(client, "alice")
    response = result["response"]
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] == 300
    assert body["user"]["login_count"] == 1
    claims = decode_token(
        body["access_token"],
        settings.jwt_secret,
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        now=clock.now(),
    )
    assert claims["sub"] == "alice"
    assert claims["jti"] == body["session_id"]
    assert claims["fpr"] == fingerprint(public_key)
    assert claims["exp"] == int(clock.now()) + settings.jwt_ttl_seconds


async def test_token_authenticates_me_endpoint(client: AsyncClient) -> None:
    _, _, _, result = await authenticate(client, "alice")
    token = result["response"].json()["access_token"]
    response = await client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["username"] == "alice"
    assert body["login_count"] == 1
    assert body["session_id"]
    assert body["token_expires_at"]


async def test_duplicate_username_is_conflict(client: AsyncClient) -> None:
    _, public_key = identity("alice")
    assert (await register(client, "alice", public_key)).status_code == 201
    other_private, other_public = identity("alice-other")
    second = await register(client, "alice", other_public)
    assert second.status_code == 409
    assert second.json()["error"]["code"] == "username_taken"


async def test_challenge_unknown_user_is_not_found(client: AsyncClient) -> None:
    response = await request_challenge(client, "nobody")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "unknown_user"


async def test_malformed_public_key_hex_is_validation_error(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/auth/register",
        json={"username": "alice", "public_key": "z" * 512},
    )
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert error["details"]["errors"][0]["loc"] == "body.public_key"


async def test_malformed_nonce_hex_is_validation_error(client: AsyncClient) -> None:
    _, public_key = identity("alice")
    await register(client, "alice", public_key)
    response = await client.post(
        VERIFY_URL,
        json={
            "username": "alice",
            "commitment": encode_hex(2),
            "response": encode_hex(1),
            "nonce": "0" * 63,
        },
    )
    assert response.status_code == 422
    assert response.json()["error"]["details"]["errors"][0]["loc"] == "body.nonce"


async def test_wrong_key_is_rejected(client: AsyncClient) -> None:
    _, public_key = identity("alice")
    await register(client, "alice", public_key)
    challenge = (await request_challenge(client, "alice")).json()
    wrong_private, _ = identity("mallory")
    proof = sign(wrong_private, challenge)
    response = await client.post(VERIFY_URL, json=verify_payload("alice", proof))
    assert response.status_code == 401
    error = response.json()["error"]
    assert error["code"] == "invalid_proof"
    assert error["details"]["reason"] == "proof_mismatch"


async def test_tampered_challenge_context_is_rejected(client: AsyncClient) -> None:
    private_key, public_key = identity("alice")
    await register(client, "alice", public_key)
    challenge = (await request_challenge(client, "alice")).json()
    nonce = bytes.fromhex(challenge["nonce"])
    proof = schnorr.create_proof(
        private_key, nonce, challenge["context"] + "-tampered", commitment_scalar=12345
    )
    response = await client.post(
        VERIFY_URL,
        json=verify_payload("alice", proof, nonce=nonce),
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_proof"


async def test_tampered_nonce_is_rejected(client: AsyncClient) -> None:
    private_key, public_key = identity("alice")
    await register(client, "alice", public_key)
    challenge = (await request_challenge(client, "alice")).json()
    nonce = bytes.fromhex(challenge["nonce"])
    proof = schnorr.create_proof(private_key, nonce, challenge["context"])
    tampered_nonce = bytes([nonce[0] ^ 0xFF]) + nonce[1:]
    response = await client.post(
        VERIFY_URL, json=verify_payload("alice", proof, nonce=tampered_nonce)
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "nonce_expired_or_unknown"


async def test_tampered_response_is_rejected(client: AsyncClient) -> None:
    private_key, public_key = identity("alice")
    await register(client, "alice", public_key)
    challenge = (await request_challenge(client, "alice")).json()
    proof = sign(private_key, challenge)
    response = await client.post(
        VERIFY_URL, json=verify_payload("alice", tamper_response(proof))
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_proof"


async def test_tampered_commitment_is_rejected(client: AsyncClient) -> None:
    private_key, public_key = identity("alice")
    await register(client, "alice", public_key)
    challenge = (await request_challenge(client, "alice")).json()
    proof = sign(private_key, challenge)
    response = await client.post(
        VERIFY_URL, json=verify_payload("alice", tamper_commitment(proof))
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_proof"


async def test_replay_after_consumption_is_rejected(client: AsyncClient) -> None:
    _, _, _, result = await authenticate(client, "alice")
    assert result["response"].status_code == 200
    proof = result["proof"]
    replay = await client.post(VERIFY_URL, json=verify_payload("alice", proof))
    assert replay.status_code == 401
    error = replay.json()["error"]
    assert error["code"] == "nonce_replayed"
    assert error["details"]["reason"] == "nonce_replayed"


async def test_failed_proof_burns_the_nonce(client: AsyncClient) -> None:
    private_key, public_key = identity("alice")
    await register(client, "alice", public_key)
    challenge = (await request_challenge(client, "alice")).json()
    proof = sign(private_key, challenge)
    failed = await client.post(
        VERIFY_URL, json=verify_payload("alice", tamper_response(proof))
    )
    assert failed.status_code == 401
    retry = await client.post(VERIFY_URL, json=verify_payload("alice", proof))
    assert retry.status_code == 401
    assert retry.json()["error"]["code"] == "nonce_replayed"


async def test_expired_nonce_is_rejected(client: AsyncClient, clock) -> None:
    private_key, public_key = identity("alice")
    await register(client, "alice", public_key)
    challenge = (await request_challenge(client, "alice")).json()
    proof = sign(private_key, challenge)
    clock.advance(31)
    response = await client.post(VERIFY_URL, json=verify_payload("alice", proof))
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "nonce_expired_or_unknown"


async def test_nonce_cannot_be_redeemed_for_another_identity(client: AsyncClient) -> None:
    _, alice_public = identity("alice")
    _, bob_public = identity("bob")
    await register(client, "alice", alice_public)
    await register(client, "bob", bob_public)
    challenge = (await request_challenge(client, "alice")).json()
    bob_private, _ = identity("bob")
    proof = sign(bob_private, challenge)
    response = await client.post(VERIFY_URL, json=verify_payload("bob", proof))
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "nonce_subject_mismatch"


async def test_usernames_are_normalized_to_lowercase(client: AsyncClient) -> None:
    private_key, public_key = identity("CaseUser")
    response = await client.post(
        "/api/v1/auth/register",
        json={"username": "CaseUser", "public_key": encode_hex(public_key)},
    )
    assert response.status_code == 201
    assert response.json()["username"] == "caseuser"
    challenge = (await request_challenge(client, "CASEUSER")).json()
    assert challenge["username"] == "caseuser"
    proof = sign(private_key, challenge)
    verified = await client.post(VERIFY_URL, json=verify_payload("caseuser", proof))
    assert verified.status_code == 200


async def test_independent_challenges_can_both_be_redeemed(client: AsyncClient) -> None:
    private_key, public_key = identity("alice")
    await register(client, "alice", public_key)
    first = (await request_challenge(client, "alice")).json()
    second = (await request_challenge(client, "alice")).json()
    first_proof = sign(private_key, first, seed="one")
    second_proof = sign(private_key, second, seed="two")
    first_response = await client.post(VERIFY_URL, json=verify_payload("alice", first_proof))
    second_response = await client.post(VERIFY_URL, json=verify_payload("alice", second_proof))
    assert first_response.status_code == 200
    assert second_response.status_code == 200
    assert first_response.json()["session_id"] != second_response.json()["session_id"]


@pytest.mark.parametrize("bad_key", ["0" * 512, format(P - 1, "x").zfill(512)])
async def test_out_of_subgroup_public_keys_are_rejected(
    client: AsyncClient, bad_key: str
) -> None:
    response = await client.post(
        "/api/v1/auth/register", json={"username": "alice", "public_key": bad_key}
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_public_key"


async def test_verify_request_rejects_extra_fields(client: AsyncClient) -> None:
    _, public_key = identity("alice")
    await register(client, "alice", public_key)
    challenge = (await request_challenge(client, "alice")).json()
    response = await client.post(
        VERIFY_URL,
        json={
            "username": "alice",
            "commitment": encode_hex(G),
            "response": encode_hex(1),
            "nonce": challenge["nonce"],
            "context": "attacker-controlled",
        },
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
