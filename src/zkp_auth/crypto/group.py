"""RFC 3526 2048-bit MODP group (group 14) used by the Schnorr protocol.

The prime p is a safe prime, so the subgroup of quadratic residues has prime
order q = (p - 1) / 2. Because p = 7 (mod 8), 2 is a quadratic residue and
therefore generates exactly that order-q subgroup; the Schnorr identification
scheme is instantiated over <g> of prime order q.
"""

from __future__ import annotations

from typing import Final

GROUP_ID: Final[str] = "rfc3526-group14-2048"
GROUP_NAME: Final[str] = "RFC 3526 group 14 (2048-bit MODP)"
FIELD_BITS: Final[int] = 2048
FIELD_BYTES: Final[int] = FIELD_BITS // 8
HEX_DIGITS: Final[int] = FIELD_BYTES * 2

# RFC 3526, section 3: 2048-bit MODP group, generator 2.
MODP14_HEX: Final[str] = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)

P: Final[int] = int(MODP14_HEX, 16)
Q: Final[int] = (P - 1) // 2
G: Final[int] = 2

_HEX_CHARS: Final[frozenset[str]] = frozenset("0123456789abcdefABCDEF")


class GroupEncodingError(ValueError):
    """Raised when a group element cannot be decoded from its canonical form."""


def _validate_byte_length(byte_length: int) -> None:
    if byte_length < 1:
        raise GroupEncodingError("byte_length must be positive")


def encode_int(value: int, byte_length: int = FIELD_BYTES) -> bytes:
    """Encode a non-negative integer as fixed-width big-endian bytes."""

    _validate_byte_length(byte_length)
    if not isinstance(value, int) or isinstance(value, bool):
        raise GroupEncodingError("value must be an integer")
    if value < 0:
        raise GroupEncodingError("value must be non-negative")
    if value >= 1 << (byte_length * 8):
        raise GroupEncodingError(f"value does not fit in {byte_length} bytes")
    return value.to_bytes(byte_length, "big")


def decode_int(data: bytes, byte_length: int = FIELD_BYTES) -> int:
    """Decode fixed-width big-endian bytes into an integer."""

    _validate_byte_length(byte_length)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise GroupEncodingError("data must be bytes")
    raw = bytes(data)
    if len(raw) != byte_length:
        raise GroupEncodingError(f"expected {byte_length} bytes, got {len(raw)}")
    return int.from_bytes(raw, "big")


def encode_hex(value: int, byte_length: int = FIELD_BYTES) -> str:
    """Canonical lowercase hex encoding of a group element."""

    return encode_int(value, byte_length).hex()


def decode_hex(text: str, byte_length: int = FIELD_BYTES) -> int:
    """Strictly decode fixed-width hex; whitespace, prefixes and short strings fail."""

    if not isinstance(text, str):
        raise GroupEncodingError("hex value must be a string")
    expected = byte_length * 2
    if len(text) != expected:
        raise GroupEncodingError(f"expected {expected} hexadecimal characters, got {len(text)}")
    if any(char not in _HEX_CHARS for char in text):
        raise GroupEncodingError("value contains non-hexadecimal characters")
    return int(text, 16)


def is_group_element(value: int) -> bool:
    """True when value lies in the order-q subgroup (and is not the identity)."""

    if not isinstance(value, int) or isinstance(value, bool):
        return False
    if not 1 < value < P:
        return False
    return pow(value, Q, P) == 1


def validate_group() -> bool:
    """Self-check the embedded group constants; raises ValueError when inconsistent."""

    if P.bit_length() != FIELD_BITS:
        raise ValueError(f"prime must be {FIELD_BITS} bits, got {P.bit_length()}")
    if P % 8 != 7:
        raise ValueError("prime must satisfy p = 7 (mod 8) for g = 2 to have order q")
    if 2 * Q + 1 != P:
        raise ValueError("q must equal (p - 1) / 2")
    if pow(G, Q, P) != 1:
        raise ValueError("generator does not have order q")
    if pow(G, 2, P) == 1:
        raise ValueError("generator is degenerate")
    return True


def group_parameters() -> dict[str, object]:
    """Public group description returned to clients so both sides agree."""

    return {
        "id": GROUP_ID,
        "name": GROUP_NAME,
        "bits": FIELD_BITS,
        "field_bytes": FIELD_BYTES,
        "p": MODP14_HEX,
        "q": format(Q, "x").zfill(HEX_DIGITS),
        "g": format(G, "x").zfill(HEX_DIGITS),
        "encoding": "fixed-width big-endian, 256 bytes per element",
        "hash": "SHA-256",
        "nonce_bytes": 32,
    }
