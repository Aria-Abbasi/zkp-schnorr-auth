"""FastAPI application factory: middleware, structured errors and health probes."""

from __future__ import annotations

import logging
import re
import time
import uuid
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .. import PROTOCOL_VERSION, __version__
from ..clock import Clock, SystemClock
from ..config import Settings
from ..errors import AppError
from ..logging_conf import configure_logging, get_request_id, set_request_id
from ..service import AuthService
from .routes import router
from .schemas import HealthResponse, ReadinessResponse

logger = logging.getLogger("zkp_auth.api")

REQUEST_ID_HEADER = "X-Request-ID"
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}


def _error_response(
    status_code: int,
    code: str,
    message: str,
    *,
    details: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {"code": code, "message": message}
    if details:
        body["details"] = details
    request_id = get_request_id()
    if request_id:
        body["request_id"] = request_id
    return JSONResponse(status_code=status_code, content={"error": body}, headers=headers)


def _install_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        if exc.status_code >= 500:
            logger.error(
                "application_error",
                extra={"code": exc.code, "path": request.url.path, "status": exc.status_code},
            )
        return JSONResponse(
            status_code=exc.status_code,
            content=exc.to_payload(get_request_id()),
            headers=exc.headers or None,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        details = [
            {
                "loc": ".".join(str(part) for part in error.get("loc", ())),
                "msg": str(error.get("msg", "invalid value")),
                "type": str(error.get("type", "value_error")),
            }
            for error in exc.errors()[:20]
        ]
        return _error_response(
            422, "validation_error", "Request body or parameters are invalid.", details={"errors": details}
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        codes = {
            400: ("bad_request", "Bad request."),
            404: ("not_found", "The requested resource does not exist."),
            405: ("method_not_allowed", "Method not allowed for this resource."),
        }
        code, message = codes.get(exc.status_code, ("http_error", "Request failed."))
        headers = dict(getattr(exc, "headers", None) or {})
        return _error_response(exc.status_code, code, message, headers=headers)

    @app.exception_handler(Exception)
    async def handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "unhandled_exception",
            extra={"path": request.url.path, "method": request.method},
        )
        return _error_response(
            500, "internal_error", "An unexpected error occurred. Use the request id when reporting it."
        )


def _install_middleware(app: FastAPI, settings: Settings) -> None:
    @app.middleware("http")
    async def request_context(request: Request, call_next: Any) -> Response:
        incoming = request.headers.get(REQUEST_ID_HEADER, "")
        request_id = incoming if _REQUEST_ID_RE.fullmatch(incoming) else uuid.uuid4().hex
        set_request_id(request_id)
        started = time.perf_counter()
        try:
            response: Response = await call_next(request)
        except Exception:
            logger.exception(
                "request_failed",
                extra={
                    "method": request.method,
                    "path": request.url.path,
                    "client_ip": request.client.host if request.client else "unknown",
                    "duration_ms": round((time.perf_counter() - started) * 1000, 3),
                },
            )
            set_request_id(None)
            raise
        duration_ms = round((time.perf_counter() - started) * 1000, 3)
        response.headers[REQUEST_ID_HEADER] = request_id
        is_docs_page = request.url.path in {"/docs", "/redoc"}
        for name, value in _SECURITY_HEADERS.items():
            if name == "Content-Security-Policy" and is_docs_page:
                continue
            response.headers.setdefault(name, value)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("Pragma", "no-cache")
        logger.info(
            "request_completed",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "client_ip": request.client.host if request.client else "unknown",
                "duration_ms": duration_ms,
            },
        )
        set_request_id(None)
        return response


def create_app(
    settings: Settings | None = None,
    *,
    clock: Clock | None = None,
    nonce_store: Any | None = None,
    rate_limiter: Any | None = None,
    service: AuthService | None = None,
) -> FastAPI:
    """Build the ASGI application. Storage is initialised synchronously."""

    settings = settings or Settings.from_env()
    settings.validate()
    active_clock = clock or SystemClock()
    configure_logging(settings.log_level, settings.log_format)
    auth_service = service or AuthService.build(
        settings,
        clock=active_clock,
        nonce_store=nonce_store,
        rate_limiter=rate_limiter,
    )
    app = FastAPI(
        title="zkp-schnorr-auth API",
        version=__version__,
        summary="Zero-knowledge Schnorr passwordless authentication",
        description=(
            "Register a public key, request a single-use nonce, submit a Schnorr proof, "
            "and receive a short-lived HS256 access token. Passwords are never transmitted."
        ),
        license_info={"name": "MIT", "url": "https://opensource.org/licenses/MIT"},
        openapi_tags=[
            {"name": "auth", "description": "Registration, proof verification and sessions."},
            {"name": "protocol", "description": "Public group parameters and protocol metadata."},
            {"name": "ops", "description": "Liveness and readiness probes."},
        ],
        contact={"name": "Aria Abbasi"},
    )
    app.state.settings = settings
    app.state.service = auth_service
    app.state.clock = active_clock
    app.state.started_at = active_clock.now()

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=[REQUEST_ID_HEADER],
        max_age=600,
    )
    _install_middleware(app, settings)
    _install_exception_handlers(app)
    app.include_router(router)

    @app.get("/", tags=["ops"], summary="Service metadata")
    def root() -> dict[str, Any]:
        return {
            "service": "zkp-schnorr-auth",
            "version": __version__,
            "protocol": PROTOCOL_VERSION,
            "docs": "/docs",
            "group": auth_service.group["id"],
            "backends": auth_service.backend_names,
        }

    @app.get(
        "/healthz",
        response_model=HealthResponse,
        tags=["ops"],
        summary="Liveness probe",
    )
    def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "uptime_seconds": round(active_clock.now() - app.state.started_at, 3),
        }

    @app.get(
        "/readyz",
        response_model=ReadinessResponse,
        tags=["ops"],
        summary="Readiness probe checking storage backends",
    )
    def readyz(response: Response) -> dict[str, Any]:
        checks = auth_service.health()
        ready = all(value != "unavailable" for value in checks.values())
        if not ready:
            response.status_code = 503
        return {
            "status": "ready" if ready else "degraded",
            "version": __version__,
            "checks": checks,
            "backends": auth_service.backend_names,
        }

    logger.info(
        "application_created",
        extra={
            "app_env": settings.app_env,
            "backends": auth_service.backend_names,
            "group": auth_service.group["id"],
        },
    )
    return app
