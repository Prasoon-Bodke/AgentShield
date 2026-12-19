"""In-memory session taint tracking for suspicious uploaded documents."""

from __future__ import annotations

_tainted_sessions: dict[str, str] = {}


def mark_tainted(session_id: str, reason: str) -> None:
    """TODO (Member 2): Mark a session as tainted with the given reason."""
    _tainted_sessions[session_id] = reason


def is_tainted(session_id: str) -> bool:
    """TODO (Member 2): Return True if the session has been marked tainted."""
    return session_id in _tainted_sessions
