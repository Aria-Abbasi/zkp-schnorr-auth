"""Minimal, strict HS256 JWT implementation (stdlib only).

Only HS256 is accepted: the verifier refuses "none" and every other algorithm,
compares signatures in constant time, and validates issuer, audience, expiry,
issued-at and subject claims. Tokens are produced with a deterministic JSON
serialization so the same claims produce byte-identical tokens.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from collections.abc import Iterable
from typing import Any, Final

ALGORITHM: Final[str] = "HS256"
MIN_SECRET_BYTES: Final[int] = 32
_B64URL_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]+$")
_HEADER: Final[dict[str, str]] = {"alg": ALGORITHM, "typ": "JWT", "kid": "hs256-v1"}


class JWTError(Exception):
    """Structured token failure carrying a stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


def b64url_encode(raw: bytes) -> str:
    """URL-safe base64 without padding."""

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Strict URL-safe base64 decoding; rejects padding and foreign characters."""

    if not isinstance(value, str) or not value:
        raise JWTError("token_malformed", "Token segment is empty.")
    if not _B64URL_RE.fullmatch(value):
        raise JWTError("token_malformed", "Token segment is not valid base64url.")
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + padding)
    except (ValueError, TypeError) as exc:
        raise JWTError("token_malformed", "Token segment is not valid base64url.") from exc


def _json_object(raw: bytes, label: str) -> dict[str, Any]:
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JWTError("token_malformed", f"Token {label} is not valid JSON.") from exc
    if not isinstance(decoded, dict):
        raise JWTError("token_malformed", f"Token {label} must be a JSON object.")
    return decoded


def sign_token(claims: dict[str, Any], secret: str) -> str:
    """Serialize and sign claims with HS256."""

    if not isinstance(secret, str) or len(secret.encode("utf-8")) < MIN_SECRET_BYTES:
        raise JWTError(
            "token_configuration_invalid",
            f"Signing key must be at least {MIN_SECRET_BYTES} bytes.",
        )
    if not isinstance(claims, dict) or not claims:
        raise JWTError("token_claims_invalid", "Claims must be a non-empty mapping.")
    payload = dict(claims)
    payload.setdefault("iat", int(time.time()))
    header_segment = b64url_encode(
        json.dumps(_HEADER, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    payload_segment = b64url_encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_segment}.{payload_segment}.{b64url_encode(signature)}"


def _numeric_claim(claims: dict[str, Any], name: str) -> float:
    if name not in claims:
        raise JWTError("token_missing_claim", f"Token is missing the {name} claim.")
    value = claims[name]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise JWTError("token_malformed", f"Token claim {name} must be numeric.")
    return float(value)


def _audience_matches(claim: Any, expected: str) -> bool:
    if isinstance(claim, str):
        return hmac.compare_digest(claim, expected)
    if isinstance(claim, list) and all(isinstance(item, str) for item in claim):
        return any(hmac.compare_digest(item, expected) for item in claim)
    return False


def decode_token(
    token: str,
    secret: str,
    *,
    issuer: str | None = None,
    audience: str | None = None,
    now: float | None = None,
    leeway: float = 0.0,
    required_claims: Iterable[str] = ("exp", "iat", "sub"),
) -> dict[str, Any]:
    """Verify signature and claims, returning the payload on success."""

    if not isinstance(token, str) or not token:
        raise JWTError("token_malformed", "Token is missing.")
    if not isinstance(secret, str) or len(secret.encode("utf-8")) < MIN_SECRET_BYTES:
        raise JWTError(
            "token_configuration_invalid",
            f"Signing key must be at least {MIN_SECRET_BYTES} bytes.",
        )
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        raise JWTError("token_malformed", "Token must have three non-empty segments.")
    header_segment, payload_segment, signature_segment = parts
    header = _json_object(b64url_decode(header_segment), "header")
    if header.get("alg") != ALGORITHM:
        raise JWTError("token_algorithm_rejected", f"Only {ALGORITHM} tokens are accepted.")
    if "typ" in header and header["typ"] != "JWT":
        raise JWTError("token_algorithm_rejected", "Token type must be JWT.")
    expected_signature = hmac.new(
        secret.encode("utf-8"),
        f"{header_segment}.{payload_segment}".encode("ascii"),
        hashlib.sha256,
    ).digest()
    try:
        actual_signature = b64url_decode(signature_segment)
    except JWTError as exc:
        raise JWTError("token_signature_invalid", "Token signature is malformed.") from exc
    if not hmac.compare_digest(expected_signature, actual_signature):
        raise JWTError("token_signature_invalid", "Token signature is invalid.")

    claims = _json_object(b64url_decode(payload_segment), "payload")
    current = float(time.time() if now is None else now)
    tolerance = max(0.0, float(leeway))

    for name in required_claims:
        if name not in claims:
            raise JWTError("token_missing_claim", f"Token is missing the {name} claim.")

    expires_at = _numeric_claim(claims, "exp")
    issued_at = _numeric_claim(claims, "iat")
    if expires_at <= issued_at:
        raise JWTError("token_malformed", "Token expiry must be after its issue time.")
    if current >= expires_at + tolerance:
        raise JWTError("token_expired", "Access token has expired.")
    if issued_at > current + tolerance:
        raise JWTError("token_issued_in_future", "Access token issue time is in the future.")
    if "nbf" in claims and _numeric_claim(claims, "nbf") > current + tolerance:
        raise JWTError("token_not_yet_valid", "Access token is not valid yet.")

    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise JWTError("token_subject_invalid", "Token subject is missing or invalid.")

    if issuer is not None:
        claim_issuer = claims.get("iss")
        if not isinstance(claim_issuer, str) or not hmac.compare_digest(claim_issuer, issuer):
            raise JWTError("token_issuer_invalid", "Token issuer is not trusted.")
    if audience is not None:
        if not _audience_matches(claims.get("aud"), audience):
            raise JWTError("token_audience_invalid", "Token audience is not accepted.")
    jti = claims.get("jti")
    if jti is not None and (not isinstance(jti, str) or not jti):
        raise JWTError("token_malformed", "Token id claim is invalid.")
    return claims


def new_session_id() -> str:
    """Opaque, unguessable session identifier (also used as the JWT jti)."""

    return secrets.token_urlsafe(24)


__all__ = [
    "ALGORITHM",
    "JWTError",
    "MIN_SECRET_BYTES",
    "b64url_decode",
    "b64url_encode",
    "decode_token",
    "new_session_id",
    "sign_token",
]
