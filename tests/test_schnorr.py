"""Schnorr identification: formula correctness, rejection paths and edge cases."""

from __future__ import annotations

import hashlib

import pytest

from zkp_auth.crypto import schnorr
from zkp_auth.crypto.group import G, P, Q, encode_int

NONCE = bytes(range(32))
CONTEXT = "zkp-schnorr-auth/v1:test:alice"


def _keypair(seed: bytes = b"alice-test-key") -> tuple[int, int]:
    private_key = schnorr.derive_private_key(seed)
    return private_key, schnorr.public_key(private_key)


def test_valid_proof_verifies() -> None:
    private_key, public_key = _keypair()
    proof = schnorr.create_proof(private_key, NONCE, CONTEXT)
    outcome = schnorr.verify_proof(
        public_key, proof.commitment, proof.response, proof.nonce, proof.context
    )
    assert outcome.valid is True
    assert outcome.reason is None
    assert schnorr.verify(proof) is True


def test_challenge_matches_documented_formula() -> None:
    private_key, public_key = _keypair(b"formula-key")
    scalar = schnorr.derive_private_key(b"formula-commitment")
    proof = schnorr.create_proof(private_key, NONCE, CONTEXT, commitment_scalar=scalar)
    transcript = (
        encode_int(G)
        + encode_int(public_key)
        + encode_int(proof.commitment)
        + NONCE
        + CONTEXT.encode("utf-8")
    )
    expected_challenge = int.from_bytes(hashlib.sha256(transcript).digest(), "big") % Q
    expected_response = (scalar + expected_challenge * private_key) % Q
    assert proof.challenge == expected_challenge
    assert proof.response == expected_response
    assert pow(G, proof.response, P) == (
        proof.commitment * pow(public_key, expected_challenge, P)
    ) % P


def test_wrong_key_is_rejected() -> None:
    private_key, public_key = _keypair(b"alice-key")
    other_private_key, _ = _keypair(b"mallory-key")
    proof = schnorr.create_proof(other_private_key, NONCE, CONTEXT, commitment_scalar=7)
    outcome = schnorr.verify_proof(
        public_key, proof.commitment, proof.response, proof.nonce, proof.context
    )
    assert outcome.valid is False
    assert outcome.reason == "proof_mismatch"


def test_tampered_response_is_rejected() -> None:
    private_key, public_key = _keypair()
    proof = schnorr.create_proof(private_key, NONCE, CONTEXT, commitment_scalar=11)
    outcome = schnorr.verify_proof(
        public_key, proof.commitment, (proof.response + 1) % Q, proof.nonce, proof.context
    )
    assert outcome.valid is False
    assert outcome.reason == "proof_mismatch"


def test_tampered_challenge_context_is_rejected() -> None:
    private_key, public_key = _keypair()
    proof = schnorr.create_proof(private_key, NONCE, CONTEXT, commitment_scalar=13)
    outcome = schnorr.verify_proof(
        public_key, proof.commitment, proof.response, proof.nonce, CONTEXT + "-tampered"
    )
    assert outcome.valid is False
    assert outcome.reason == "proof_mismatch"


def test_tampered_nonce_is_rejected() -> None:
    private_key, public_key = _keypair()
    proof = schnorr.create_proof(private_key, NONCE, CONTEXT, commitment_scalar=17)
    other_nonce = bytes([NONCE[0] ^ 0xFF]) + NONCE[1:]
    outcome = schnorr.verify_proof(
        public_key, proof.commitment, proof.response, other_nonce, CONTEXT
    )
    assert outcome.valid is False
    assert outcome.reason == "proof_mismatch"


def test_tampered_commitment_is_rejected() -> None:
    private_key, public_key = _keypair()
    proof = schnorr.create_proof(private_key, NONCE, CONTEXT, commitment_scalar=19)
    outcome = schnorr.verify_proof(
        public_key,
        (proof.commitment * G) % P,
        proof.response,
        proof.nonce,
        proof.context,
    )
    assert outcome.valid is False
    assert outcome.reason == "proof_mismatch"


@pytest.mark.parametrize("bad_commitment", [1, 0, P - 1, P])
def test_invalid_commitment_values_are_rejected(bad_commitment: int) -> None:
    _, public_key = _keypair()
    outcome = schnorr.verify_proof(public_key, bad_commitment, 1, NONCE, CONTEXT)
    assert outcome.valid is False
    assert outcome.reason == "invalid_commitment"


@pytest.mark.parametrize("bad_public_key", [1, 0, P - 1])
def test_invalid_public_keys_are_rejected(bad_public_key: int) -> None:
    outcome = schnorr.verify_proof(bad_public_key, 2, 1, NONCE, CONTEXT)
    assert outcome.valid is False
    assert outcome.reason == "invalid_public_key"


def test_response_out_of_range_is_rejected() -> None:
    private_key, public_key = _keypair()
    for value in (Q, Q + 1, P - 1):
        outcome = schnorr.verify_proof(public_key, pow(G, 3, P), value, NONCE, CONTEXT)
        assert outcome.valid is False
        assert outcome.reason == "invalid_response"


def test_boolean_response_is_not_an_integer() -> None:
    _, public_key = _keypair()
    outcome = schnorr.verify_proof(public_key, pow(G, 3, P), True, NONCE, CONTEXT)  # type: ignore[arg-type]
    assert outcome.valid is False
    assert outcome.reason == "invalid_response"


def test_short_nonce_is_rejected() -> None:
    _, public_key = _keypair()
    outcome = schnorr.verify_proof(public_key, pow(G, 3, P), 1, b"short", CONTEXT)
    assert outcome.valid is False
    assert outcome.reason == "invalid_transcript"


def test_empty_or_oversized_context_is_rejected() -> None:
    private_key, _ = _keypair()
    with pytest.raises(schnorr.SchnorrError):
        schnorr.create_proof(private_key, NONCE, "")
    with pytest.raises(schnorr.SchnorrError):
        schnorr.create_proof(private_key, NONCE, "x" * (schnorr.MAX_CONTEXT_BYTES + 1))


def test_nonce_must_be_exactly_32_bytes() -> None:
    private_key, _ = _keypair()
    with pytest.raises(schnorr.SchnorrError):
        schnorr.create_proof(private_key, b"\x00" * 31, CONTEXT)
    with pytest.raises(schnorr.SchnorrError):
        schnorr.create_proof(private_key, b"\x00" * 33, CONTEXT)


def test_commitment_scalar_range_is_enforced() -> None:
    private_key, _ = _keypair()
    with pytest.raises(schnorr.SchnorrError):
        schnorr.create_proof(private_key, NONCE, CONTEXT, commitment_scalar=0)
    with pytest.raises(schnorr.SchnorrError):
        schnorr.create_proof(private_key, NONCE, CONTEXT, commitment_scalar=Q)
    with pytest.raises(schnorr.SchnorrError):
        schnorr.create_proof(0, NONCE, CONTEXT)


def test_private_key_derivation_is_deterministic_and_bounded() -> None:
    first = schnorr.derive_private_key(b"seed-a")
    second = schnorr.derive_private_key(b"seed-a")
    other = schnorr.derive_private_key(b"seed-b")
    assert first == second
    assert first != other
    assert 1 <= first < Q
    with pytest.raises(schnorr.SchnorrError):
        schnorr.derive_private_key(b"")


def test_generated_keys_and_commitments_stay_in_range() -> None:
    assert schnorr.generate_private_key(lambda n: 0) == 1
    assert schnorr.generate_private_key(lambda n: n - 1) == Q - 1
    assert schnorr.generate_commitment_scalar(lambda n: 0) == 1
    assert schnorr.compute_commitment(Q - 1) == pow(G, Q - 1, P)


def test_challenge_changes_with_every_input() -> None:
    private_key, public_key = _keypair()
    proof = schnorr.create_proof(private_key, NONCE, CONTEXT, commitment_scalar=23)
    baseline = schnorr.compute_challenge(
        public_key, proof.commitment, NONCE, CONTEXT
    )
    assert schnorr.compute_challenge(public_key, (proof.commitment * G) % P, NONCE, CONTEXT) != baseline
    assert schnorr.compute_challenge(public_key, proof.commitment, b"\x01" * 32, CONTEXT) != baseline
    assert schnorr.compute_challenge(public_key, proof.commitment, NONCE, CONTEXT + "y") != baseline


def test_transcript_digest_is_stable_and_binds_response() -> None:
    private_key, public_key = _keypair()
    proof = schnorr.create_proof(private_key, NONCE, CONTEXT, commitment_scalar=29)
    first = schnorr.transcript_digest(
        public_key, proof.commitment, proof.response, NONCE, CONTEXT
    )
    second = schnorr.transcript_digest(
        public_key, proof.commitment, proof.response, NONCE, CONTEXT
    )
    changed = schnorr.transcript_digest(
        public_key, proof.commitment, (proof.response + 1) % Q, NONCE, CONTEXT
    )
    assert first == second
    assert first != changed
    assert len(first) == 64
