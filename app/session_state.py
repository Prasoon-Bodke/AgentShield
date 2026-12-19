"""In-memory session taint tracking for suspicious uploaded documents."""

from __future__ import annotations

from threading import Lock

_lock = Lock()
_tainted_sessions: dict[str, str] = {}


def mark_tainted(session_id: str, reason: str) -> None:
    """Mark a session as tainted with the given reason."""
    if not isinstance(session_id, str) or not session_id:
        return
    with _lock:
        _tainted_sessions[session_id] = str(reason)


def is_tainted(session_id: str) -> bool:
    """Return True if the session has been marked tainted."""
    if not isinstance(session_id, str) or not session_id:
        return False
    with _lock:
        return session_id in _tainted_sessions
