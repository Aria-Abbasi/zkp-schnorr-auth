"""Committed cross-language fixtures must reproduce exactly in Python."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from zkp_auth.crypto import group, schnorr

FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "parity_vectors.json"
DOCUMENT = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
VECTORS = DOCUMENT["vectors"]
VECTOR_IDS = [vector["id"] for vector in VECTORS]


def test_fixture_document_is_well_formed() -> None:
    assert DOCUMENT["protocol"] == "zkp-schnorr-auth/v1"
    assert DOCUMENT["group"] == group.GROUP_ID
    assert int(DOCUMENT["prime_hex"], 16) == group.P
    assert int(DOCUMENT["generator_hex"], 16) == group.G
    assert DOCUMENT["field_bytes"] == 256
    assert DOCUMENT["nonce_bytes"] == 32
    assert len(VECTORS) >= 5
    assert len(set(VECTOR_IDS)) == len(VECTORS)
    assert any(not vector["context"].isascii() for vector in VECTORS)


@pytest.mark.parametrize("vector", VECTORS, ids=VECTOR_IDS)
def test_python_matches_committed_vector(vector: dict[str, str]) -> None:
    private_key = schnorr.derive_private_key(vector["seed"].encode("utf-8"))
    nonce = bytes.fromhex(vector["nonce"])
    context = vector["context"]
    scalar = int(vector["commitment_scalar"], 16)

    assert group.encode_hex(private_key) == vector["private_key"]
    public_key = schnorr.public_key(private_key)
    assert group.encode_hex(public_key) == vector["public_key"]

    proof = schnorr.create_proof(
        private_key, nonce, context, commitment_scalar=scalar
    )
    assert group.encode_hex(proof.commitment) == vector["commitment"]
    assert group.encode_hex(proof.challenge) == vector["challenge"]
    assert group.encode_hex(proof.response) == vector["response"]
    assert (
        schnorr.compute_challenge_digest(public_key, proof.commitment, nonce, context).hex()
        == vector["challenge_digest"]
    )
    assert (
        schnorr.transcript_digest(
            public_key, proof.commitment, proof.response, nonce, context
        )
        == vector["proof_digest"]
    )
    outcome = schnorr.verify_proof(
        public_key, proof.commitment, proof.response, nonce, context
    )
    assert outcome.valid is True


@pytest.mark.parametrize("vector", VECTORS, ids=VECTOR_IDS)
def test_committed_vector_response_is_bound(vector: dict[str, str]) -> None:
    public_key = int(vector["public_key"], 16)
    commitment = int(vector["commitment"], 16)
    response = int(vector["response"], 16)
    nonce = bytes.fromhex(vector["nonce"])
    context = vector["context"]
    tampered = (response + 1) % group.Q
    outcome = schnorr.verify_proof(public_key, commitment, tampered, nonce, context)
    assert outcome.valid is False
    assert outcome.reason == "proof_mismatch"
