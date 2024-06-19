"""Helpers shared by API tests: deterministic identities, proofs and requests."""

from __future__ import annotations

from typing import Any

from httpx import AsyncClient, Response

from zkp_auth.crypto import schnorr
from zkp_auth.crypto.group import G, P, Q, encode_hex


def identity(seed: str) -> tuple[int, int]:
    """Deterministic (private key, public key) pair for a test seed."""

    private_key = schnorr.derive_private_key(seed.encode("utf-8"))
    return private_key, schnorr.public_key(private_key)


def commitment_scalar(seed: str) -> int:
    return schnorr.derive_private_key(f"commitment:{seed}".encode())


def sign(private_key: int, challenge: dict[str, Any], seed: str = "proof") -> schnorr.Proof:
    nonce = bytes.fromhex(challenge["nonce"])
    context = challenge["context"]
    return schnorr.create_proof(
        private_key, nonce, context, commitment_scalar=commitment_scalar(seed)
    )


def verify_payload(
    username: str, proof: schnorr.Proof, *, nonce: bytes | None = None
) -> dict[str, str]:
    return {
        "username": username,
        "commitment": encode_hex(proof.commitment),
        "response": encode_hex(proof.response),
        "nonce": (nonce if nonce is not None else proof.nonce).hex(),
    }


async def register(client: AsyncClient, username: str, public_key: int) -> Response:
    return await client.post(
        "/api/v1/auth/register",
        json={"username": username, "public_key": encode_hex(public_key)},
    )


async def request_challenge(client: AsyncClient, username: str) -> Response:
    return await client.post("/api/v1/auth/challenge", json={"username": username})


async def authenticate(
    client: AsyncClient,
    username: str,
    *,
    seed: str | None = None,
    proof_seed: str = "proof",
) -> tuple[int, int, dict[str, Any], dict[str, Any]]:
    """Register, request a challenge, sign it and return (x, y, challenge, verify_response)."""

    private_key, public_key = identity(seed or username)
    registered = await register(client, username, public_key)
    assert registered.status_code == 201, registered.text
    challenge_response = await request_challenge(client, username)
    assert challenge_response.status_code == 200, challenge_response.text
    challenge = challenge_response.json()
    proof = sign(private_key, challenge, proof_seed)
    verified = await client.post(
        "/api/v1/auth/verify", json=verify_payload(username, proof)
    )
    return private_key, public_key, challenge, {"response": verified, "proof": proof}


async def token_for(client: AsyncClient, username: str) -> tuple[str, dict[str, Any]]:
    _, _, _, result = await authenticate(client, username)
    response = result["response"]
    assert response.status_code == 200, response.text
    payload = response.json()
    return payload["access_token"], payload


def tamper_response(proof: schnorr.Proof, delta: int = 1) -> schnorr.Proof:
    return schnorr.Proof(
        public_key=proof.public_key,
        commitment=proof.commitment,
        response=(proof.response + delta) % Q,
        nonce=proof.nonce,
        context=proof.context,
        challenge=proof.challenge,
    )


def tamper_commitment(proof: schnorr.Proof) -> schnorr.Proof:
    return schnorr.Proof(
        public_key=proof.public_key,
        commitment=(proof.commitment * G) % P,
        response=proof.response,
        nonce=proof.nonce,
        context=proof.context,
        challenge=proof.challenge,
    )
