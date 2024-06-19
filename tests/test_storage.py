"""SQLite migrations and repositories against real temporary databases."""

from __future__ import annotations

from pathlib import Path

import pytest

from zkp_auth.clock import to_iso
from zkp_auth.storage.database import SCHEMA_VERSION, Database
from zkp_auth.storage.repositories import (
    AuditRepository,
    SessionRepository,
    UsernameAlreadyExists,
    UserRepository,
)

NOW = 1_700_000_000.0
CREATED = to_iso(NOW)


@pytest.fixture
def database(tmp_path: Path) -> Database:
    db = Database(tmp_path / "storage.db")
    db.migrate()
    return db


def test_migrations_are_idempotent(database: Database) -> None:
    assert database.applied_versions() == [SCHEMA_VERSION]
    assert database.migrate() == SCHEMA_VERSION
    assert database.applied_versions() == [SCHEMA_VERSION]
    assert database.ping() is True


def test_users_are_created_and_read(database: Database) -> None:
    users = UserRepository(database)
    created = users.create("alice", b"\x01" * 256, "fingerprint", CREATED)
    assert created.id >= 1
    assert users.get_by_username("alice") == created
    assert users.get_by_id(created.id) == created
    assert users.get_by_username("Alice") is None
    assert users.count() == 1


def test_duplicate_usernames_are_rejected(database: Database) -> None:
    users = UserRepository(database)
    users.create("alice", b"\x01" * 256, "fingerprint", CREATED)
    with pytest.raises(UsernameAlreadyExists):
        users.create("alice", b"\x02" * 256, "other", CREATED)
    assert users.count() == 1


def test_login_counters_are_persisted(database: Database) -> None:
    users = UserRepository(database)
    created = users.create("alice", b"\x01" * 256, "fingerprint", CREATED)
    assert created.login_count == 0
    updated = users.record_login(created.id, to_iso(NOW + 10))
    assert updated is not None
    assert updated.login_count == 1
    assert updated.last_login_at == to_iso(NOW + 10)
    assert users.record_login(999_999, CREATED) is None


def test_sessions_are_created_listed_and_revoked(database: Database) -> None:
    users = UserRepository(database)
    sessions = SessionRepository(database)
    user = users.create("alice", b"\x01" * 256, "fingerprint", CREATED)
    first = sessions.create(
        "session-1", user.id, CREATED, to_iso(NOW + 300), "127.0.0.1", "pytest", "digest-1"
    )
    second = sessions.create(
        "session-2", user.id, to_iso(NOW + 1), to_iso(NOW + 301), None, None, "digest-2"
    )
    assert sessions.get("session-1") == first
    assert sessions.get("missing") is None
    listed = sessions.list_for_user(user.id)
    assert [record.id for record in listed] == ["session-2", "session-1"]

    assert sessions.revoke("session-1", to_iso(NOW + 5)) is True
    assert sessions.revoke("session-1", to_iso(NOW + 6)) is False
    revoked = sessions.get("session-1")
    assert revoked is not None and revoked.revoked_at == to_iso(NOW + 5)
    assert sessions.revoke("missing", CREATED) is False
    assert second.revoked_at is None


def test_expired_sessions_are_deleted(database: Database) -> None:
    users = UserRepository(database)
    sessions = SessionRepository(database)
    user = users.create("alice", b"\x01" * 256, "fingerprint", CREATED)
    sessions.create("old", user.id, CREATED, to_iso(NOW - 100), None, None, "digest")
    sessions.create("new", user.id, CREATED, to_iso(NOW + 100), None, None, "digest")
    assert sessions.delete_expired(to_iso(NOW)) == 1
    assert sessions.get("old") is None
    assert sessions.get("new") is not None


def test_audit_events_are_recorded(database: Database) -> None:
    audit = AuditRepository(database)
    audit.record(CREATED, "login_succeeded", "alice", "127.0.0.1", '{"session": "abc"}')
    audit.record(to_iso(NOW + 1), "verification_failed", "alice", "127.0.0.1", '{"reason": "x"}')
    events = audit.recent(limit=10)
    assert [event["event"] for event in events] == ["verification_failed", "login_succeeded"]
    assert events[1]["username"] == "alice"
    assert events[1]["detail"] == '{"session": "abc"}'
    assert audit.count() == 2
    assert len(audit.recent(limit=1)) == 1
