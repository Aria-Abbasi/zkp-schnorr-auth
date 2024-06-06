"""Typed repositories over SQLite with explicit transactions and no ORM."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from .database import Database


class UsernameAlreadyExists(Exception):
    """Raised when the unique username constraint is violated."""


@dataclass(frozen=True, slots=True)
class UserRecord:
    id: int
    username: str
    public_key: bytes
    fingerprint: str
    created_at: str
    last_login_at: str | None
    login_count: int


@dataclass(frozen=True, slots=True)
class SessionRecord:
    id: str
    user_id: int
    issued_at: str
    expires_at: str
    revoked_at: str | None
    client_ip: str | None
    user_agent: str | None
    proof_digest: str


def _user(row: sqlite3.Row) -> UserRecord:
    return UserRecord(
        id=int(row["id"]),
        username=str(row["username"]),
        public_key=bytes(row["public_key"]),
        fingerprint=str(row["fingerprint"]),
        created_at=str(row["created_at"]),
        last_login_at=row["last_login_at"],
        login_count=int(row["login_count"]),
    )


def _session(row: sqlite3.Row) -> SessionRecord:
    return SessionRecord(
        id=str(row["id"]),
        user_id=int(row["user_id"]),
        issued_at=str(row["issued_at"]),
        expires_at=str(row["expires_at"]),
        revoked_at=row["revoked_at"],
        client_ip=row["client_ip"],
        user_agent=row["user_agent"],
        proof_digest=str(row["proof_digest"]),
    )


class UserRepository:
    def __init__(self, database: Database) -> None:
        self._database = database

    def create(
        self, username: str, public_key: bytes, fingerprint: str, created_at: str
    ) -> UserRecord:
        try:
            with self._database.connection(write=True) as connection:
                cursor = connection.execute(
                    "INSERT INTO users(username, public_key, fingerprint, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (username, public_key, fingerprint, created_at),
                )
                user_id = int(cursor.lastrowid)
                row = connection.execute(
                    "SELECT * FROM users WHERE id = ?", (user_id,)
                ).fetchone()
        except sqlite3.IntegrityError as exc:
            raise UsernameAlreadyExists(username) from exc
        if row is None:
            raise sqlite3.DatabaseError("inserted user row disappeared")
        return _user(row)

    def get_by_username(self, username: str) -> UserRecord | None:
        with self._database.connection() as connection:
            row = connection.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
        return _user(row) if row is not None else None

    def get_by_id(self, user_id: int) -> UserRecord | None:
        with self._database.connection() as connection:
            row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _user(row) if row is not None else None

    def record_login(self, user_id: int, logged_in_at: str) -> UserRecord | None:
        with self._database.connection(write=True) as connection:
            connection.execute(
                "UPDATE users SET last_login_at = ?, login_count = login_count + 1 "
                "WHERE id = ?",
                (logged_in_at, user_id),
            )
            row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _user(row) if row is not None else None

    def count(self) -> int:
        with self._database.connection() as connection:
            row = connection.execute("SELECT COUNT(*) AS total FROM users").fetchone()
        return int(row["total"]) if row is not None else 0


class SessionRepository:
    def __init__(self, database: Database) -> None:
        self._database = database

    def create(
        self,
        session_id: str,
        user_id: int,
        issued_at: str,
        expires_at: str,
        client_ip: str | None,
        user_agent: str | None,
        proof_digest: str,
    ) -> SessionRecord:
        with self._database.connection(write=True) as connection:
            connection.execute(
                "INSERT INTO sessions(id, user_id, issued_at, expires_at, client_ip, "
                "user_agent, proof_digest) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (session_id, user_id, issued_at, expires_at, client_ip, user_agent, proof_digest),
            )
            row = connection.execute(
                "SELECT * FROM sessions WHERE id = ?", (session_id,)
            ).fetchone()
        if row is None:
            raise sqlite3.DatabaseError("inserted session row disappeared")
        return _session(row)

    def get(self, session_id: str) -> SessionRecord | None:
        with self._database.connection() as connection:
            row = connection.execute(
                "SELECT * FROM sessions WHERE id = ?", (session_id,)
            ).fetchone()
        return _session(row) if row is not None else None

    def revoke(self, session_id: str, revoked_at: str) -> bool:
        with self._database.connection(write=True) as connection:
            cursor = connection.execute(
                "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (revoked_at, session_id),
            )
            changed = cursor.rowcount
        return changed > 0

    def list_for_user(self, user_id: int, limit: int = 20) -> list[SessionRecord]:
        with self._database.connection() as connection:
            rows = connection.execute(
                "SELECT * FROM sessions WHERE user_id = ? ORDER BY issued_at DESC LIMIT ?",
                (user_id, max(1, min(limit, 100))),
            ).fetchall()
        return [_session(row) for row in rows]

    def delete_expired(self, before: str) -> int:
        with self._database.connection(write=True) as connection:
            cursor = connection.execute(
                "DELETE FROM sessions WHERE expires_at < ?", (before,)
            )
            deleted = cursor.rowcount
        return deleted


class AuditRepository:
    def __init__(self, database: Database) -> None:
        self._database = database

    def record(
        self,
        occurred_at: str,
        event: str,
        username: str | None,
        client_ip: str | None,
        detail: str | None = None,
    ) -> None:
        with self._database.connection(write=True) as connection:
            connection.execute(
                "INSERT INTO audit_events(occurred_at, event, username, client_ip, detail) "
                "VALUES (?, ?, ?, ?, ?)",
                (occurred_at, event, username, client_ip, detail),
            )

    def recent(self, limit: int = 50) -> list[dict[str, object]]:
        with self._database.connection() as connection:
            rows = connection.execute(
                "SELECT id, occurred_at, event, username, client_ip, detail "
                "FROM audit_events ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        return [dict(row) for row in rows]

    def count(self) -> int:
        with self._database.connection() as connection:
            row = connection.execute("SELECT COUNT(*) AS total FROM audit_events").fetchone()
        return int(row["total"]) if row is not None else 0
