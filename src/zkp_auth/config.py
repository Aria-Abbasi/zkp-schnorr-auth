"""Environment-driven configuration with fail-closed production checks."""

from __future__ import annotations

import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .errors import ConfigurationError

MIN_SECRET_LENGTH = 32
SUPPORTED_ENVS = ("development", "test", "production")


def _read_text(env: Mapping[str, str], name: str, default: str = "") -> str:
    raw = env.get(name)
    if raw is None:
        return default
    return raw.strip()


def _read_int(env: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    raw = _read_text(env, name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer, got {raw!r}") from exc
    if not low <= value <= high:
        raise ConfigurationError(f"{name} must be between {low} and {high}, got {value}")
    return value


def _read_float(env: Mapping[str, str], name: str, default: float, low: float, high: float) -> float:
    raw = _read_text(env, name)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be a number, got {raw!r}") from exc
    if not low <= value <= high:
        raise ConfigurationError(f"{name} must be between {low} and {high}, got {value}")
    return value


def _read_csv(env: Mapping[str, str], name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = _read_text(env, name)
    if not raw:
        return default
    values = tuple(item.strip() for item in raw.split(",") if item.strip())
    return values or default


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable runtime settings; every field maps to an environment variable."""

    app_env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    database_path: Path = field(default_factory=lambda: Path("var/zkp_auth.db"))
    redis_url: str | None = None
    jwt_secret: str = ""
    jwt_ttl_seconds: int = 300
    jwt_issuer: str = "zkp-schnorr-auth"
    jwt_audience: str = "zkp-schnorr-auth-web"
    nonce_ttl_seconds: float = 30.0
    rate_limit_window_seconds: float = 60.0
    rate_limit_register: int = 10
    rate_limit_challenge: int = 30
    rate_limit_verify: int = 30
    cors_origins: tuple[str, ...] = ("http://localhost:5173", "http://127.0.0.1:5173")
    log_level: str = "INFO"
    log_format: str = "json"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        source = os.environ if env is None else env
        app_env = _read_text(source, "APP_ENV", "development").lower()
        if app_env not in SUPPORTED_ENVS:
            raise ConfigurationError(f"APP_ENV must be one of {SUPPORTED_ENVS}, got {app_env!r}")
        log_format = _read_text(source, "LOG_FORMAT", "json").lower()
        if log_format not in {"json", "console"}:
            raise ConfigurationError("LOG_FORMAT must be 'json' or 'console'")
        log_level = _read_text(source, "LOG_LEVEL", "INFO").upper()
        if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ConfigurationError("LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR or CRITICAL")
        redis_url = _read_text(source, "REDIS_URL") or None
        if redis_url is not None and not redis_url.startswith(("redis://", "rediss://", "unix://")):
            raise ConfigurationError("REDIS_URL must start with redis://, rediss:// or unix://")
        return cls(
            app_env=app_env,
            host=_read_text(source, "HOST", "127.0.0.1") or "127.0.0.1",
            port=_read_int(source, "PORT", 8000, 1, 65535),
            database_path=Path(_read_text(source, "DATABASE_PATH", "var/zkp_auth.db") or "var/zkp_auth.db"),
            redis_url=redis_url,
            jwt_secret=_read_text(source, "JWT_SECRET"),
            jwt_ttl_seconds=_read_int(source, "JWT_TTL_SECONDS", 300, 30, 3600),
            jwt_issuer=_read_text(source, "JWT_ISSUER", "zkp-schnorr-auth") or "zkp-schnorr-auth",
            jwt_audience=_read_text(source, "JWT_AUDIENCE", "zkp-schnorr-auth-web") or "zkp-schnorr-auth-web",
            nonce_ttl_seconds=_read_float(source, "NONCE_TTL_SECONDS", 30.0, 1.0, 300.0),
            rate_limit_window_seconds=_read_float(source, "RATE_LIMIT_WINDOW_SECONDS", 60.0, 1.0, 3600.0),
            rate_limit_register=_read_int(source, "RATE_LIMIT_REGISTER", 10, 1, 100000),
            rate_limit_challenge=_read_int(source, "RATE_LIMIT_CHALLENGE", 30, 1, 100000),
            rate_limit_verify=_read_int(source, "RATE_LIMIT_VERIFY", 30, 1, 100000),
            cors_origins=_read_csv(
                source,
                "CORS_ORIGINS",
                ("http://localhost:5173", "http://127.0.0.1:5173"),
            ),
            log_level=log_level,
            log_format=log_format,
        )

    def resolve_secret(self) -> str:
        """Return a usable signing key, generating an ephemeral one in dev only."""

        if len(self.jwt_secret) >= MIN_SECRET_LENGTH:
            return self.jwt_secret
        if self.jwt_secret:
            raise ConfigurationError(
                f"JWT_SECRET must be at least {MIN_SECRET_LENGTH} characters "
                f"(got {len(self.jwt_secret)})"
            )
        if self.app_env == "production":
            raise ConfigurationError("JWT_SECRET is required when APP_ENV=production")
        return secrets.token_urlsafe(48)

    def validate(self) -> None:
        """Validate cross-field invariants; raises ConfigurationError."""

        if self.app_env not in SUPPORTED_ENVS:
            raise ConfigurationError(f"unsupported APP_ENV: {self.app_env}")
        if not 30 <= self.jwt_ttl_seconds <= 3600:
            raise ConfigurationError("JWT_TTL_SECONDS must be between 30 and 3600")
        if not 1.0 <= self.nonce_ttl_seconds <= 300.0:
            raise ConfigurationError("NONCE_TTL_SECONDS must be between 1 and 300")
        if not 1.0 <= self.rate_limit_window_seconds <= 3600.0:
            raise ConfigurationError("RATE_LIMIT_WINDOW_SECONDS must be between 1 and 3600")
        for name in ("rate_limit_register", "rate_limit_challenge", "rate_limit_verify"):
            if getattr(self, name) < 1:
                raise ConfigurationError(f"{name} must be >= 1")
        if self.nonce_ttl_seconds > self.jwt_ttl_seconds:
            raise ConfigurationError("NONCE_TTL_SECONDS must not exceed JWT_TTL_SECONDS")
        self.resolve_secret()

    def as_public_dict(self) -> dict[str, object]:
        """Configuration that is safe to expose on health endpoints (no secrets)."""

        return {
            "app_env": self.app_env,
            "jwt_issuer": self.jwt_issuer,
            "jwt_audience": self.jwt_audience,
            "jwt_ttl_seconds": self.jwt_ttl_seconds,
            "nonce_ttl_seconds": self.nonce_ttl_seconds,
            "rate_limit_window_seconds": self.rate_limit_window_seconds,
            "database_path": str(self.database_path),
        }
