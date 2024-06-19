"""HS256 token signing and verification, including every rejection path."""

from __future__ import annotations

import json

import pytest

from zkp_auth.crypto.jwt import (
    JWTError,
    b64url_decode,
    b64url_encode,
    decode_token,
    new_session_id,
    sign_token,
)

SECRET = "unit-test-signing-key-0123456789abcdef"
OTHER_SECRET = "another-signing-key-fedcba9876543210"
NOW = 1_700_000_000.0


def _claims(**overrides: object) -> dict[str, object]:
    claims: dict[str, object] = {
        "iss": "zkp-schnorr-auth-test",
        "aud": "zkp-schnorr-auth-test-web",
        "sub": "alice",
        "iat": int(NOW),
        "exp": int(NOW) + 300,
        "jti": "session-abc",
        "scope": "authenticate",
    }
    claims.update(overrides)
    return claims


def _sign(claims: dict[str, object], secret: str = SECRET) -> str:
    return sign_token(claims, secret)


def _decode(token: str, **kwargs: object) -> dict[str, object]:
    options: dict[str, object] = {
        "issuer": "zkp-schnorr-auth-test",
        "audience": "zkp-schnorr-auth-test-web",
        "now": NOW,
    }
    options.update(kwargs)
    return decode_token(token, SECRET, **options)


def test_roundtrip_preserves_claims() -> None:
    token = _sign(_claims())
    decoded = _decode(token)
    assert decoded["sub"] == "alice"
    assert decoded["jti"] == "session-abc"
    assert decoded["exp"] == int(NOW) + 300
    assert token.count(".") == 2


def test_signing_is_deterministic() -> None:
    assert _sign(_claims()) == _sign(_claims())


def test_tampered_payload_is_rejected() -> None:
    token = _sign(_claims())
    header, _, signature = token.split(".")
    forged_payload = b64url_encode(json.dumps(_claims(sub="mallory")).encode("utf-8"))
    with pytest.raises(JWTError) as error:
        _decode(f"{header}.{forged_payload}.{signature}")
    assert error.value.code == "token_signature_invalid"


def test_wrong_secret_is_rejected() -> None:
    token = _sign(_claims(), OTHER_SECRET)
    with pytest.raises(JWTError) as error:
        _decode(token)
    assert error.value.code == "token_signature_invalid"


def test_expired_token_is_rejected() -> None:
    token = _sign(_claims(iat=int(NOW) - 400, exp=int(NOW) - 100))
    with pytest.raises(JWTError) as error:
        _decode(token)
    assert error.value.code == "token_expired"


def test_leeway_allows_recent_expiry() -> None:
    token = _sign(_claims(iat=int(NOW) - 400, exp=int(NOW) - 2))
    decoded = _decode(token, leeway=5)
    assert decoded["sub"] == "alice"
    with pytest.raises(JWTError):
        _decode(token, leeway=0)


def test_future_issue_time_is_rejected() -> None:
    token = _sign(_claims(iat=int(NOW) + 3600, exp=int(NOW) + 7200))
    with pytest.raises(JWTError) as error:
        _decode(token)
    assert error.value.code == "token_issued_in_future"


def test_not_before_is_enforced() -> None:
    token = _sign(_claims(nbf=int(NOW) + 60))
    with pytest.raises(JWTError) as error:
        _decode(token)
    assert error.value.code == "token_not_yet_valid"


def test_issuer_mismatch_is_rejected() -> None:
    token = _sign(_claims(iss="evil-issuer"))
    with pytest.raises(JWTError) as error:
        _decode(token)
    assert error.value.code == "token_issuer_invalid"


def test_audience_mismatch_is_rejected() -> None:
    token = _sign(_claims(aud="another-audience"))
    with pytest.raises(JWTError) as error:
        _decode(token)
    assert error.value.code == "token_audience_invalid"


def test_audience_list_is_accepted() -> None:
    token = _sign(_claims(aud=["service-a", "zkp-schnorr-auth-test-web"]))
    assert _decode(token)["sub"] == "alice"


def test_missing_claim_is_rejected() -> None:
    claims = _claims()
    claims.pop("sub")
    with pytest.raises(JWTError) as error:
        _decode(_sign(claims), required_claims=("exp", "iat", "sub"))
    assert error.value.code == "token_missing_claim"


def test_expiry_must_follow_issue_time() -> None:
    token = _sign(_claims(iat=int(NOW), exp=int(NOW)))
    with pytest.raises(JWTError) as error:
        _decode(token)
    assert error.value.code == "token_malformed"


def test_alg_none_is_rejected() -> None:
    header = b64url_encode(b'{"alg":"none","typ":"JWT"}')
    payload = b64url_encode(json.dumps(_claims()).encode("utf-8"))
    token = f"{header}.{payload}.{b64url_encode(b'signature')}"
    with pytest.raises(JWTError) as error:
        _decode(token)
    assert error.value.code == "token_algorithm_rejected"


def test_alg_hs512_is_rejected() -> None:
    header = b64url_encode(b'{"alg":"HS512","typ":"JWT"}')
    payload = b64url_encode(json.dumps(_claims()).encode("utf-8"))
    token = f"{header}.{payload}.{b64url_encode(b'signature')}"
    with pytest.raises(JWTError) as error:
        _decode(token)
    assert error.value.code == "token_algorithm_rejected"


@pytest.mark.parametrize("token", ["", "abc", "a.b", "a.b.c.d", "..", "a..c"])
def test_malformed_tokens_are_rejected(token: str) -> None:
    with pytest.raises(JWTError):
        _decode(token)


def test_short_secret_is_refused() -> None:
    with pytest.raises(JWTError) as error:
        sign_token(_claims(), "too-short")
    assert error.value.code == "token_configuration_invalid"
    with pytest.raises(JWTError):
        decode_token(_sign(_claims()), "too-short", now=NOW)


def test_empty_jti_is_rejected() -> None:
    token = _sign(_claims(jti=""))
    with pytest.raises(JWTError) as error:
        _decode(token)
    assert error.value.code == "token_malformed"


def test_empty_claims_are_rejected() -> None:
    with pytest.raises(JWTError) as error:
        sign_token({}, SECRET)
    assert error.value.code == "token_claims_invalid"


def test_base64url_is_strict() -> None:
    with pytest.raises(JWTError):
        b64url_decode("abc=")
    with pytest.raises(JWTError):
        b64url_decode("a+b/")
    with pytest.raises(JWTError):
        b64url_decode("")
    assert b64url_decode(b64url_encode(b"hello")) == b"hello"


def test_new_session_id_is_unique_and_url_safe() -> None:
    first = new_session_id()
    second = new_session_id()
    assert first != second
    assert len(first) >= 24
    assert all(character.isalnum() or character in "-_" for character in first)
