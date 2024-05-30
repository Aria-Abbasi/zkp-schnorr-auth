"""Domain errors translated into structured HTTP responses by the API layer."""

from __future__ import annotations

from typing import Any


class AppError(Exception):
    """Base class for expected, structured application failures."""

    status_code: int = 500
    code: str = "internal_error"
    message: str = "Unexpected error."

    def __init__(
        self,
        message: str | None = None,
        *,
        code: str | None = None,
        status_code: int | None = None,
        details: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.message = message or self.message
        self.code = code or self.code
        self.status_code = status_code or self.status_code
        self.details = details or {}
        self.headers = headers or {}
        super().__init__(self.message)

    def to_payload(self, request_id: str | None = None) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            error["details"] = self.details
        if request_id:
            error["request_id"] = request_id
        return {"error": error}


class ValidationFailure(AppError):
    """Input failed semantic validation (well-formed but unusable)."""

    status_code = 400
    code = "validation_error"
    message = "The supplied input is invalid."


class UnauthorizedError(AppError):
    """Authentication material is missing, expired, or incorrect."""

    status_code = 401
    code = "unauthorized"
    message = "Authentication failed."

    def __init__(self, message: str | None = None, *, code: str | None = None, **kwargs: Any) -> None:
        headers = kwargs.pop("headers", {})
        headers.setdefault("WWW-Authenticate", 'Bearer realm="zkp-schnorr-auth"')
        super().__init__(message, code=code, headers=headers, **kwargs)


class ForbiddenError(AppError):
    status_code = 403
    code = "forbidden"
    message = "The requested operation is not allowed."


class NotFoundError(AppError):
    status_code = 404
    code = "not_found"
    message = "The requested resource does not exist."


class ConflictError(AppError):
    status_code = 409
    code = "conflict"
    message = "The resource already exists."


class RateLimitedError(AppError):
    status_code = 429
    code = "rate_limited"
    message = "Too many requests; slow down and retry."


class ServiceUnavailableError(AppError):
    status_code = 503
    code = "service_unavailable"
    message = "A required dependency is unavailable."


class ConfigurationError(RuntimeError):
    """Raised at startup when configuration is unsafe or inconsistent."""
