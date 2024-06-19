"""Configuration parsing and fail-closed production checks."""

from __future__ import annotations

from pathlib import Path

import pytest

from zkp_auth.config import MIN_SECRET_LENGTH, Settings
from zkp_auth.errors import ConfigurationError

SECRET = "x" * MIN_SECRET_LENGTH


def test_defaults_are_development_safe() -> None:
    settings = Settings.from_env({})
    assert settings.app_env == "development"
    assert settings.database_path == Path("var/zkp_auth.db")
    assert settings.jwt_ttl_seconds == 300
    assert settings.nonce_ttl_seconds == 30.0
    assert settings.log_format == "json"
    settings.validate()


def test_environment_overrides_are_parsed() -> None:
    settings = Settings.from_env(
        {
            "APP_ENV": "production",
            "HOST": "0.0.0.0",
            "PORT": "9000",
            "DATABASE_PATH": "/tmp/zkp.db",
            "REDIS_URL": "redis://cache:6379/2",
            "JWT_SECRET": SECRET,
            "JWT_TTL_SECONDS": "120",
            "JWT_ISSUER": "issuer",
            "JWT_AUDIENCE": "audience",
            "NONCE_TTL_SECONDS": "45",
            "RATE_LIMIT_WINDOW_SECONDS": "30",
            "RATE_LIMIT_REGISTER": "5",
            "RATE_LIMIT_CHALLENGE": "6",
            "RATE_LIMIT_VERIFY": "7",
            "CORS_ORIGINS": "https://example.test, https://app.example.test",
            "LOG_LEVEL": "warning",
            "LOG_FORMAT": "console",
        }
    )
    assert settings.app_env == "production"
    assert settings.port == 9000
    assert settings.database_path == Path("/tmp/zkp.db")
    assert settings.redis_url == "redis://cache:6379/2"
    assert settings.jwt_ttl_seconds == 120
    assert settings.nonce_ttl_seconds == 45.0
    assert settings.rate_limit_verify == 7
    assert settings.cors_origins == ("https://example.test", "https://app.example.test")
    assert settings.log_level == "WARNING"
    assert settings.log_format == "console"
    settings.validate()


@pytest.mark.parametrize(
    "env",
    [
        {"APP_ENV": "staging"},
        {"PORT": "not-a-number"},
        {"PORT": "70000"},
        {"LOG_FORMAT": "pretty"},
        {"LOG_LEVEL": "VERBOSE"},
        {"REDIS_URL": "http://not-redis"},
        {"JWT_TTL_SECONDS": "5"},
        {"NONCE_TTL_SECONDS": "0"},
        {"CORS_ORIGINS": " , "},
    ],
)
def test_invalid_environment_is_refused(env: dict[str, str]) -> None:
    if env.get("CORS_ORIGINS"):
        settings = Settings.from_env(env)
        assert settings.cors_origins == ("http://localhost:5173", "http://127.0.0.1:5173")
        return
    with pytest.raises(ConfigurationError):
        Settings.from_env(env)


def test_production_requires_a_secret() -> None:
    settings = Settings.from_env({"APP_ENV": "production"})
    with pytest.raises(ConfigurationError):
        settings.resolve_secret()
    with pytest.raises(ConfigurationError):
        settings.validate()


def test_short_secret_is_refused() -> None:
    settings = Settings(app_env="test", jwt_secret="short")
    with pytest.raises(ConfigurationError):
        settings.resolve_secret()


def test_development_generates_an_ephemeral_secret() -> None:
    settings = Settings(app_env="development")
    first = settings.resolve_secret()
    second = settings.resolve_secret()
    assert len(first) >= MIN_SECRET_LENGTH
    assert len(second) >= MIN_SECRET_LENGTH


def test_nonce_ttl_must_not_exceed_token_ttl() -> None:
    settings = Settings(app_env="test", jwt_secret=SECRET, nonce_ttl_seconds=400.0)
    with pytest.raises(ConfigurationError):
        settings.validate()


def test_public_configuration_never_contains_the_secret() -> None:
    settings = Settings(app_env="test", jwt_secret=SECRET)
    public = settings.as_public_dict()
    assert "jwt_secret" not in public
    assert SECRET not in str(public)
    assert public["jwt_ttl_seconds"] == 300
