"""Schnorr identification over the RFC 3526 group-14 prime-order subgroup.

Protocol (Fiat-Shamir, non-interactive with a server-issued nonce):

    Y = g^x mod p                       public identity
    R = g^r mod p                       commitment, r uniform in [1, q-1]
    c = SHA256(g || Y || R || n || ctx) mod q
    s = (r + c * x) mod q
    accept iff g^s == R * Y^c (mod p)

All group elements are encoded as 256-byte big-endian values and the 32-byte
nonce is appended raw; the context string is appended UTF-8 encoded.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from .group import (
    FIELD_BYTES,
    G,
    GroupEncodingError,
    P,
    Q,
    encode_int,
    is_group_element,
)

NONCE_BYTES: Final[int] = 32
MAX_CONTEXT_BYTES: Final[int] = 256

RandBelow = Callable[[int], int]


class SchnorrError(ValueError):
    """Raised when protocol inputs are structurally invalid."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class Proof:
    """A complete non-interactive Schnorr proof transcript."""

    public_key: int
    commitment: int
    response: int
    nonce: bytes
    context: str
    challenge: int


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Outcome of proof verification plus a stable machine-readable reason."""

    valid: bool
    reason: str | None = None


def _check_context(context: str) -> bytes:
    if not isinstance(context, str):
        raise SchnorrError("invalid_context", "context must be a string")
    if not context:
        raise SchnorrError("invalid_context", "context must not be empty")
    encoded = context.encode("utf-8")
    if len(encoded) > MAX_CONTEXT_BYTES:
        raise SchnorrError(
            "invalid_context",
            f"context must be at most {MAX_CONTEXT_BYTES} UTF-8 bytes",
        )
    return encoded


def _check_nonce(nonce: bytes) -> bytes:
    if not isinstance(nonce, (bytes, bytearray, memoryview)):
        raise SchnorrError("invalid_nonce", "nonce must be bytes")
    raw = bytes(nonce)
    if len(raw) != NONCE_BYTES:
        raise SchnorrError("invalid_nonce", f"nonce must be exactly {NONCE_BYTES} bytes")
    return raw


def _check_scalar(value: int, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise SchnorrError(f"invalid_{name}", f"{name} must be an integer")
    if not 1 <= value < Q:
        raise SchnorrError(f"invalid_{name}", f"{name} must be in [1, q-1]")
    return value


def generate_private_key(randbelow: RandBelow = secrets.randbelow) -> int:
    """Sample a private key uniformly from [1, q-1]."""

    return randbelow(Q - 1) + 1


def derive_private_key(seed: bytes) -> int:
    """Derive a deterministic private key from a seed (fixtures and demos only).

    The derivation is NOT used by the registration flow; it exists so the
    cross-language parity fixtures have reproducible inputs.
    """

    if not isinstance(seed, (bytes, bytearray, memoryview)) or not bytes(seed):
        raise SchnorrError("invalid_seed", "seed must be non-empty bytes")
    digest = hashlib.sha256(bytes(seed)).digest()
    return int.from_bytes(digest, "big") % (Q - 1) + 1


def public_key(private_key: int) -> int:
    """Compute Y = g^x mod p."""

    _check_scalar(private_key, "private_key")
    return pow(G, private_key, P)


def generate_commitment_scalar(randbelow: RandBelow = secrets.randbelow) -> int:
    """Sample the ephemeral commitment scalar r uniformly from [1, q-1]."""

    return randbelow(Q - 1) + 1


def compute_commitment(commitment_scalar: int) -> int:
    """Compute R = g^r mod p."""

    _check_scalar(commitment_scalar, "commitment_scalar")
    return pow(G, commitment_scalar, P)


def challenge_message(public_key_value: int, commitment: int, nonce: bytes, context: str) -> bytes:
    """Canonical byte string hashed to derive the challenge."""

    if not is_group_element(public_key_value):
        raise SchnorrError("invalid_public_key", "public key is not a subgroup element")
    if not is_group_element(commitment):
        raise SchnorrError("invalid_commitment", "commitment is not a subgroup element")
    return (
        encode_int(G)
        + encode_int(public_key_value)
        + encode_int(commitment)
        + _check_nonce(nonce)
        + _check_context(context)
    )


def compute_challenge_digest(
    public_key_value: int, commitment: int, nonce: bytes, context: str
) -> bytes:
    """SHA-256 digest of the canonical challenge message."""

    return hashlib.sha256(
        challenge_message(public_key_value, commitment, nonce, context)
    ).digest()


def compute_challenge(public_key_value: int, commitment: int, nonce: bytes, context: str) -> int:
    """c = SHA256(g || Y || R || nonce || context) mod q."""

    return int.from_bytes(
        compute_challenge_digest(public_key_value, commitment, nonce, context), "big"
    ) % Q


def compute_response(commitment_scalar: int, challenge: int, private_key: int) -> int:
    """s = (r + c * x) mod q."""

    _check_scalar(commitment_scalar, "commitment_scalar")
    _check_scalar(private_key, "private_key")
    if not isinstance(challenge, int) or isinstance(challenge, bool) or not 0 <= challenge < Q:
        raise SchnorrError("invalid_challenge", "challenge must be in [0, q-1]")
    return (commitment_scalar + challenge * private_key) % Q


def create_proof(
    private_key: int,
    nonce: bytes,
    context: str,
    commitment_scalar: int | None = None,
    randbelow: RandBelow = secrets.randbelow,
) -> Proof:
    """Produce a full non-interactive proof for a server-issued nonce."""

    private_key = _check_scalar(private_key, "private_key")
    nonce = _check_nonce(nonce)
    _check_context(context)
    scalar = (
        _check_scalar(commitment_scalar, "commitment_scalar")
        if commitment_scalar is not None
        else generate_commitment_scalar(randbelow)
    )
    public_value = pow(G, private_key, P)
    commitment = pow(G, scalar, P)
    challenge = compute_challenge(public_value, commitment, nonce, context)
    response = compute_response(scalar, challenge, private_key)
    return Proof(
        public_key=public_value,
        commitment=commitment,
        response=response,
        nonce=nonce,
        context=context,
        challenge=challenge,
    )


def _constant_time_int_equal(left: int, right: int) -> bool:
    return hmac.compare_digest(
        left.to_bytes(FIELD_BYTES, "big"), right.to_bytes(FIELD_BYTES, "big")
    )


def verify_proof(
    public_key_value: int,
    commitment: int,
    response: int,
    nonce: bytes,
    context: str,
) -> VerificationResult:
    """Check g^s == R * Y^c (mod p) with full structural validation."""

    if not is_group_element(public_key_value):
        return VerificationResult(False, "invalid_public_key")
    if not is_group_element(commitment):
        return VerificationResult(False, "invalid_commitment")
    if not isinstance(response, int) or isinstance(response, bool):
        return VerificationResult(False, "invalid_response")
    if not 0 <= response < Q:
        return VerificationResult(False, "invalid_response")
    try:
        challenge = compute_challenge(public_key_value, commitment, nonce, context)
    except (SchnorrError, GroupEncodingError):
        return VerificationResult(False, "invalid_transcript")
    left = pow(G, response, P)
    right = (commitment * pow(public_key_value, challenge, P)) % P
    if not _constant_time_int_equal(left, right):
        return VerificationResult(False, "proof_mismatch")
    return VerificationResult(True)


def verify(proof: Proof) -> bool:
    """Convenience wrapper returning a boolean for a Proof value."""

    result = verify_proof(
        proof.public_key,
        proof.commitment,
        proof.response,
        proof.nonce,
        proof.context,
    )
    return result.valid


def transcript_digest(
    public_key_value: int, commitment: int, response: int, nonce: bytes, context: str
) -> str:
    """Digest binding a verified proof to an issued session (audit trail)."""

    if not 0 <= response < Q:
        raise SchnorrError("invalid_response", "response must be in [0, q-1]")
    message = (
        encode_int(G)
        + encode_int(public_key_value)
        + encode_int(commitment)
        + _check_nonce(nonce)
        + _check_context(context)
        + encode_int(response)
    )
    return hashlib.sha256(message).hexdigest()


__all__ = [
    "MAX_CONTEXT_BYTES",
    "NONCE_BYTES",
    "Proof",
    "SchnorrError",
    "VerificationResult",
    "challenge_message",
    "compute_challenge",
    "compute_challenge_digest",
    "compute_commitment",
    "compute_response",
    "create_proof",
    "derive_private_key",
    "generate_commitment_scalar",
    "generate_private_key",
    "public_key",
    "transcript_digest",
    "verify",
    "verify_proof",
]
