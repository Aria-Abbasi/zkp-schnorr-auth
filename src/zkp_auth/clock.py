"""Clock abstraction so protocol timestamps are testable and deterministic."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol


class Clock(Protocol):
    """Minimal wall-clock interface used by the auth service."""

    def now(self) -> float:
        """Return the current UNIX timestamp in seconds."""


class SystemClock:
    """Production clock backed by time.time()."""

    __slots__ = ()

    def now(self) -> float:
        import time

        return time.time()


class ManualClock:
    """Deterministic clock for tests; time only moves when told to."""

    __slots__ = ("_now",)

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self._now = float(start)

    def now(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        if seconds < 0:
            raise ValueError("manual clock cannot move backwards")
        self._now += float(seconds)
        return self._now

    def set(self, timestamp: float) -> float:
        self._now = float(timestamp)
        return self._now


def to_iso(timestamp: float) -> str:
    """Render a UNIX timestamp as a second-precision UTC ISO-8601 string."""

    return datetime.fromtimestamp(float(timestamp), tz=UTC).isoformat(timespec="seconds")


def from_iso(value: str) -> float:
    """Parse an ISO-8601 string into a UNIX timestamp, rejecting naive values."""

    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone offset")
    return parsed.timestamp()
