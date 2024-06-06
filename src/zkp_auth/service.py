"""Authentication service: registration, challenges, proof verification, sessions."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import secrets
from dataclasses import dataclass
from typing import Any

from . import PROTOCOL_VERSION
from .clock import Clock, SystemClock, from_iso, to_iso
from .config import Settings
from .crypto.group import (
    GroupEncodingError,
    Q,
    decode_hex,
    encode_int,
    group_parameters,
    is_group_element,
)
from .crypto.jwt import JWTError, decode_token, new_session_id, sign_token
from .crypto.schnorr import (
    NONCE_BYTES,
    VerificationResult,
    transcript_digest,
    verify_proof,
)
from .errors import (
    ConflictError,
    NotFoundError,
    RateLimitedError,
    UnauthorizedError,
    ValidationFailure,
)
from .nonce_store import NonceStore, build_nonce_store
from .rate_limit import RateLimiter, build_rate_limiter
from .storage.database import Database
from .storage.repositories import (
    AuditRepository,
    SessionRecord,
    SessionRepository,
    UsernameAlreadyExists,
    UserRecord,
    UserRepository,
)

logger = logging.getLogger("zkp_auth.service")

USERNAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,31}$")
USERNAME_PATTERN_SOURCE = r"^[a-z0-9][a-z0-9_.-]{2,31}$"
FINGERPRINT_LENGTH = 32


@dataclass(frozen=True, slots=True)
class Challenge:
    username: str
    fingerprint: str
    nonce: bytes
    context: str
    issued_at: str
    expires_at: str
    expires_in: float
    client_ip: str | None


@dataclass(frozen=True, slots=True)
class IssuedToken:
    access_token: str
    claims: dict[str, Any]
    session: SessionRecord
    user: UserRecord
    expires_in: int


@dataclass(frozen=True, slots=True)
class AuthenticatedSession:
    user: UserRecord
    session: SessionRecord
    claims: dict[str, Any]


@dataclass(frozen=True, slots=True)
class SessionView:
    session: SessionRecord
    current: bool


@dataclass(frozen=True, slots=True)
class RevocationResult:
    session_id: str
    revoked: bool
    user: UserRecord


def normalize_username(raw: str) -> str:
    """Trim and lowercase, then enforce the documented username alphabet."""

    if not isinstance(raw, str):
        raise ValidationFailure("username must be a string", details={"field": "username"})
    candidate = raw.strip().lower()
    if not USERNAME_PATTERN.fullmatch(candidate):
        raise ValidationFailure(
            "username must be 3-32 characters: lowercase letters, digits, dot, dash or underscore, "
            "starting with a letter or digit",
            details={"field": "username"},
        )
    return candidate


def parse_public_key(value: str) -> int:
    try:
        decoded = decode_hex(value)
    except GroupEncodingError as exc:
        raise ValidationFailure(
            str(exc), code="invalid_public_key", details={"field": "public_key"}
        ) from exc
    if not is_group_element(decoded):
        raise ValidationFailure(
            "public key must be a non-identity element of the order-q subgroup",
            code="invalid_public_key",
            details={"field": "public_key"},
        )
    return decoded


def parse_commitment(value: str) -> int:
    try:
        decoded = decode_hex(value)
    except GroupEncodingError as exc:
        raise ValidationFailure(
            str(exc), code="invalid_commitment", details={"field": "commitment"}
        ) from exc
    if not is_group_element(decoded):
        raise ValidationFailure(
            "commitment must be a non-identity element of the order-q subgroup",
            code="invalid_commitment",
            details={"field": "commitment"},
        )
    return decoded


def parse_response(value: str) -> int:
    try:
        decoded = decode_hex(value)
    except GroupEncodingError as exc:
        raise ValidationFailure(
            str(exc), code="invalid_response", details={"field": "response"}
        ) from exc
    if not 0 <= decoded < Q:
        raise ValidationFailure(
            "response must be in [0, q-1]", code="invalid_response", details={"field": "response"}
        )
    return decoded


def parse_nonce(value: str) -> bytes:
    try:
        decoded = decode_hex(value, NONCE_BYTES)
    except GroupEncodingError as exc:
        raise ValidationFailure(
            str(exc), code="invalid_nonce", details={"field": "nonce"}
        ) from exc
    return decoded.to_bytes(NONCE_BYTES, "big")


def fingerprint_of(public_key_bytes: bytes) -> str:
    return hashlib.sha256(public_key_bytes).hexdigest()[:FINGERPRINT_LENGTH]


class AuthService:
    """Coordinates proof verification, nonce consumption, persistence and JWTs."""

    def __init__(
        self,
        settings: Settings,
        *,
        secret: str,
        clock: Clock,
        database: Database,
        users: UserRepository,
        sessions: SessionRepository,
        audit: AuditRepository,
        nonce_store: NonceStore,
        rate_limiter: RateLimiter,
    ) -> None:
        self.settings = settings
        self.secret = secret
        self.clock = clock
        self.database = database
        self.users = users
        self.sessions = sessions
        self.audit = audit
        self.nonce_store = nonce_store
        self.rate_limiter = rate_limiter

    @classmethod
    def build(
        cls,
        settings: Settings,
        *,
        clock: Clock | None = None,
        nonce_store: NonceStore | None = None,
        rate_limiter: RateLimiter | None = None,
        secret: str | None = None,
    ) -> AuthService:
        settings.validate()
        active_clock = clock or SystemClock()
        database = Database(settings.database_path)
        database.migrate()
        return cls(
            settings,
            secret=secret or settings.resolve_secret(),
            clock=active_clock,
            database=database,
            users=UserRepository(database),
            sessions=SessionRepository(database),
            audit=AuditRepository(database),
            nonce_store=nonce_store or build_nonce_store(settings, active_clock),
            rate_limiter=rate_limiter or build_rate_limiter(settings, active_clock),
        )

    @property
    def group(self) -> dict[str, object]:
        return group_parameters()

    @property
    def backend_names(self) -> dict[str, str]:
        return {
            "database": "sqlite",
            "nonce_store": self.nonce_store.backend_name,
            "rate_limiter": self.rate_limiter.backend_name,
        }

    def health(self) -> dict[str, str]:
        return {
            "database": "ok" if self.database.ping() else "unavailable",
            "nonce_store": self.nonce_store.backend_name
            if self.nonce_store.ping()
            else "unavailable",
            "rate_limiter": self.rate_limiter.backend_name
            if self.rate_limiter.ping()
            else "unavailable",
        }

    def register(
        self,
        username: str,
        public_key_hex: str,
        *,
        client_ip: str | None = None,
    ) -> UserRecord:
        normalized = normalize_username(username)
        self._enforce_rate_limit("register", client_ip, self.settings.rate_limit_register)
        public_value = parse_public_key(public_key_hex)
        public_bytes = encode_int(public_value)
        fingerprint = fingerprint_of(public_bytes)
        now = self.clock.now()
        try:
            user = self.users.create(
                normalized, public_bytes, fingerprint, to_iso(now)
            )
        except UsernameAlreadyExists as exc:
            self._audit("registration_rejected", normalized, client_ip, {"reason": "username_taken"})
            logger.warning("registration_rejected", extra={"username": normalized, "reason": "username_taken"})
            raise ConflictError(
                "Username is already registered.",
                code="username_taken",
                details={"field": "username"},
            ) from exc
        self._audit("user_registered", normalized, client_ip, {"fingerprint": fingerprint})
        logger.info(
            "user_registered",
            extra={"username": normalized, "fingerprint": fingerprint, "client_ip": client_ip},
        )
        return user

    def issue_challenge(self, username: str, *, client_ip: str | None = None) -> Challenge:
        normalized = normalize_username(username)
        self._enforce_rate_limit("challenge", client_ip, self.settings.rate_limit_challenge)
        user = self.users.get_by_username(normalized)
        if user is None:
            self._audit("challenge_rejected", normalized, client_ip, {"reason": "unknown_user"})
            raise NotFoundError(
                "No account is registered for that username.",
                code="unknown_user",
                details={"field": "username"},
            )
        now = self.clock.now()
        ttl = self.settings.nonce_ttl_seconds
        nonce = secrets.token_bytes(NONCE_BYTES)
        context = f"{PROTOCOL_VERSION}:{self.settings.jwt_issuer}:{normalized}"
        self.nonce_store.issue(nonce, normalized, context, ttl, to_iso(now))
        logger.info(
            "challenge_issued",
            extra={"username": normalized, "client_ip": client_ip, "ttl_seconds": ttl},
        )
        return Challenge(
            username=normalized,
            fingerprint=user.fingerprint,
            nonce=nonce,
            context=context,
            issued_at=to_iso(now),
            expires_at=to_iso(now + ttl),
            expires_in=ttl,
            client_ip=client_ip,
        )

    def verify(
        self,
        username: str,
        commitment_hex: str,
        response_hex: str,
        nonce_hex: str,
        *,
        client_ip: str | None = None,
        user_agent: str | None = None,
    ) -> IssuedToken:
        normalized = normalize_username(username)
        self._enforce_rate_limit("verify", client_ip, self.settings.rate_limit_verify)
        commitment = parse_commitment(commitment_hex)
        response = parse_response(response_hex)
        nonce = parse_nonce(nonce_hex)

        user = self.users.get_by_username(normalized)
        if user is None:
            self._audit("verification_failed", normalized, client_ip, {"reason": "unknown_user"})
            raise NotFoundError(
                "No account is registered for that username.", code="unknown_user"
            )

        consumption = self.nonce_store.consume(nonce)
        if not consumption.ok or consumption.payload is None:
            if consumption.reason == "replayed":
                self._audit(
                    "verification_failed", normalized, client_ip, {"reason": "nonce_replayed"}
                )
                logger.warning(
                    "replay_rejected", extra={"username": normalized, "client_ip": client_ip}
                )
                raise UnauthorizedError(
                    "This challenge nonce has already been consumed.",
                    code="nonce_replayed",
                    details={"reason": "nonce_replayed"},
                )
            self._audit(
                "verification_failed", normalized, client_ip, {"reason": "nonce_unknown_or_expired"}
            )
            raise UnauthorizedError(
                "The challenge nonce is unknown or has expired.",
                code="nonce_expired_or_unknown",
                details={"reason": "nonce_unknown_or_expired"},
            )
        if consumption.payload.username != normalized:
            self._audit(
                "verification_failed", normalized, client_ip, {"reason": "nonce_subject_mismatch"}
            )
            raise UnauthorizedError(
                "The challenge was issued for a different identity.",
                code="nonce_subject_mismatch",
                details={"reason": "nonce_subject_mismatch"},
            )

        context = consumption.payload.context
        outcome: VerificationResult = verify_proof(
            int.from_bytes(user.public_key, "big"), commitment, response, nonce, context
        )
        if not outcome.valid:
            reason = outcome.reason or "proof_mismatch"
            self._audit("verification_failed", normalized, client_ip, {"reason": reason})
            logger.warning(
                "verification_failed",
                extra={"username": normalized, "client_ip": client_ip, "reason": reason},
            )
            raise UnauthorizedError(
                "The Schnorr proof did not verify.",
                code="invalid_proof",
                details={"reason": reason},
            )

        now = self.clock.now()
        issued_at = int(now)
        expires_at_epoch = now + self.settings.jwt_ttl_seconds
        session_id = new_session_id()
        claims: dict[str, Any] = {
            "iss": self.settings.jwt_issuer,
            "aud": self.settings.jwt_audience,
            "sub": normalized,
            "iat": issued_at,
            "exp": int(expires_at_epoch),
            "jti": session_id,
            "scope": "authenticate",
            "fpr": user.fingerprint,
        }
        token = sign_token(claims, self.secret)
        digest = transcript_digest(
            int.from_bytes(user.public_key, "big"), commitment, response, nonce, context
        )
        session = self.sessions.create(
            session_id,
            user.id,
            to_iso(now),
            to_iso(expires_at_epoch),
            client_ip,
            user_agent,
            digest,
        )
        updated_user = self.users.record_login(user.id, to_iso(now)) or user
        self._audit(
            "login_succeeded",
            normalized,
            client_ip,
            {"session": session_id[:8], "fingerprint": user.fingerprint},
        )
        logger.info(
            "login_succeeded",
            extra={
                "username": normalized,
                "client_ip": client_ip,
                "session": session_id[:8],
                "proof_digest": digest[:16],
            },
        )
        return IssuedToken(
            access_token=token,
            claims=claims,
            session=session,
            user=updated_user,
            expires_in=max(1, int(expires_at_epoch) - issued_at),
        )

    def introspect(self, token: str) -> AuthenticatedSession:
        try:
            claims = decode_token(
                token,
                self.secret,
                issuer=self.settings.jwt_issuer,
                audience=self.settings.jwt_audience,
                now=self.clock.now(),
            )
        except JWTError as exc:
            logger.warning("token_rejected", extra={"reason": exc.code})
            raise UnauthorizedError(exc.message, code=exc.code) from exc
        session_id = claims.get("jti")
        if not isinstance(session_id, str) or not session_id:
            raise UnauthorizedError(
                "Access token has no session identifier.", code="token_missing_claim"
            )
        session = self.sessions.get(session_id)
        if session is None:
            logger.warning("session_rejected", extra={"reason": "unknown_session"})
            raise UnauthorizedError(
                "The session referenced by this token does not exist.", code="session_unknown"
            )
        if session.revoked_at is not None:
            logger.warning("session_rejected", extra={"reason": "revoked"})
            raise UnauthorizedError(
                "This session has been revoked.", code="session_revoked"
            )
        if from_iso(session.expires_at) <= self.clock.now():
            logger.warning("session_rejected", extra={"reason": "expired"})
            raise UnauthorizedError("This session has expired.", code="session_expired")
        user = self.users.get_by_id(session.user_id)
        if user is None:
            raise UnauthorizedError(
                "The account for this session no longer exists.", code="session_unknown"
            )
        if claims.get("sub") != user.username:
            raise UnauthorizedError(
                "Token subject does not match the stored session.", code="session_identity_mismatch"
            )
        return AuthenticatedSession(user=user, session=session, claims=claims)

    def revoke(self, token: str) -> RevocationResult:
        authenticated = self.introspect(token)
        revoked = self.sessions.revoke(authenticated.session.id, to_iso(self.clock.now()))
        self._audit(
            "session_revoked",
            authenticated.user.username,
            authenticated.session.client_ip,
            {"session": authenticated.session.id[:8], "changed": revoked},
        )
        logger.info(
            "session_revoked",
            extra={"username": authenticated.user.username, "session": authenticated.session.id[:8]},
        )
        return RevocationResult(
            session_id=authenticated.session.id,
            revoked=revoked,
            user=authenticated.user,
        )

    def list_sessions(self, token: str) -> list[SessionView]:
        authenticated = self.introspect(token)
        records = self.sessions.list_for_user(authenticated.user.id, limit=25)
        return [
            SessionView(session=record, current=record.id == authenticated.session.id)
            for record in records
        ]

    def _enforce_rate_limit(self, scope: str, client_ip: str | None, limit: int) -> None:
        identifier = (client_ip or "unknown").strip() or "unknown"
        digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:32]
        decision = self.rate_limiter.hit(
            f"{scope}:{digest}", limit, self.settings.rate_limit_window_seconds
        )
        if not decision.allowed:
            self._audit("rate_limited", None, client_ip, {"scope": scope, "limit": limit})
            logger.warning(
                "rate_limited",
                extra={"scope": scope, "limit": limit, "retry_after": round(decision.retry_after, 2)},
            )
            raise RateLimitedError(
                details={
                    "scope": scope,
                    "limit": limit,
                    "retry_after": round(decision.retry_after, 2),
                },
                headers={"Retry-After": str(max(1, math.ceil(decision.retry_after)))},
            )

    def _audit(
        self,
        event: str,
        username: str | None,
        client_ip: str | None,
        detail: dict[str, Any] | None = None,
    ) -> None:
        try:
            self.audit.record(
                to_iso(self.clock.now()),
                event,
                username,
                client_ip,
                json.dumps(detail, sort_keys=True) if detail else None,
            )
        except Exception:
            logger.exception("audit_write_failed", extra={"event": event})

__all__ = [
    "AuthService",
    "AuthenticatedSession",
    "Challenge",
    "IssuedToken",
    "RevocationResult",
    "SessionView",
    "USERNAME_PATTERN_SOURCE",
    "fingerprint_of",
    "normalize_username",
    "parse_commitment",
    "parse_nonce",
    "parse_public_key",
    "parse_response",
]
