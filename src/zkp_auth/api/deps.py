"""FastAPI dependencies: service access, client address and bearer tokens."""

from __future__ import annotations

from fastapi import Depends, Request

from ..config import Settings
from ..errors import UnauthorizedError
from ..service import AuthenticatedSession, AuthService


def get_service(request: Request) -> AuthService:
    service = getattr(request.app.state, "service", None)
    if service is None:
        raise RuntimeError("authentication service is not configured on the app")
    return service


def get_settings(request: Request) -> Settings:
    settings = getattr(request.app.state, "settings", None)
    if settings is None:
        raise RuntimeError("settings are not configured on the app")
    return settings


def client_ip(request: Request) -> str:
    if request.client is None or not request.client.host:
        return "unknown"
    return request.client.host


def bearer_token(request: Request) -> str:
    header = request.headers.get("authorization")
    if not header:
        raise UnauthorizedError("Missing Authorization header.", code="missing_token")
    scheme, separator, token = header.partition(" ")
    if not separator or scheme.lower() != "bearer" or not token.strip():
        raise UnauthorizedError(
            "Authorization header must use the Bearer scheme with a token.",
            code="invalid_authorization_header",
        )
    return token.strip()


def current_session(
    token: str = Depends(bearer_token),
    service: AuthService = Depends(get_service),
) -> AuthenticatedSession:
    return service.introspect(token)
