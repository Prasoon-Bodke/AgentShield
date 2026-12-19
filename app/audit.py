"""Audit event persistence (in-memory fake for skeleton)."""

from __future__ import annotations

_events: list[dict] = []


def log_event(event: dict) -> None:
    """TODO (Member 3): Persist event to Postgres security_events via AUDIT_DATABASE_URL."""
    try:
        _events.append(dict(event))
    except Exception:
        return None


def get_recent_events(limit: int = 50) -> list[dict]:
    """TODO (Member 3): Return newest-first audit events from Postgres security_events."""
    if limit <= 0:
        return []
    return list(reversed(_events[-limit:]))
