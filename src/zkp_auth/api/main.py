"""ASGI entrypoint used by uvicorn and the Docker image."""

from __future__ import annotations

from .app import create_app

app = create_app()

__all__ = ["app"]
