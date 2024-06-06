"""SQLite persistence: schema migrations and typed repositories."""

from .database import SCHEMA_VERSION, Database
from .repositories import (
    AuditRepository,
    SessionRecord,
    SessionRepository,
    UsernameAlreadyExists,
    UserRecord,
    UserRepository,
)

__all__ = [
    "SCHEMA_VERSION",
    "AuditRepository",
    "Database",
    "SessionRecord",
    "SessionRepository",
    "UserRecord",
    "UserRepository",
    "UsernameAlreadyExists",
]
