"""In-memory session context and taint tracking with 12-hour expiry."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from threading import Lock

SESSION_TTL_SECONDS = 12 * 3600  # 12 hours


@dataclass
class SessionContext:
    """Security context for an authenticated AgentShield session."""

    session_id: str
    role: str
    root_intent: str = ""
    canary: str = ""
    untrusted_seen: bool = False
    untrusted_entities: set[str] = field(default_factory=set)
    quarantined_docs: list[str] = field(default_factory=list)
    llm_calls: int = 0


_lock = Lock()
_sessions: dict[str, tuple[float, SessionContext]] = {}


def _generate_canary() -> str:
    """Return a fresh canary token formatted as CNRY- plus 16 random hex characters."""
    return f"CNRY-{secrets.token_hex(8)}"


def _prune_expired_locked(now: float) -> None:
    """Remove expired sessions while the caller holds _lock."""
    expired_ids = [sid for sid, (exp, _) in _sessions.items() if now >= exp]
    for sid in expired_ids:
        del _sessions[sid]


def create_context(session_id: str, role: str) -> SessionContext:
    """Create and store a new SessionContext with a 12-hour TTL and unique canary."""
    if not isinstance(session_id, str) or not session_id.strip():
        raise ValueError("session_id must be a non-empty string.")
    if not isinstance(role, str):
        raise ValueError("role must be a string.")
    clean_id = session_id.strip()
    ctx = SessionContext(
        session_id=clean_id,
        role=role,
        canary=_generate_canary(),
    )
    now = time.time()
    with _lock:
        _prune_expired_locked(now)
        _sessions[clean_id] = (now + SESSION_TTL_SECONDS, ctx)
    return ctx


def get_context(session_id: str) -> SessionContext | None:
    """Return the unexpired SessionContext for session_id, or None."""
    if not isinstance(session_id, str) or not session_id:
        return None
    now = time.time()
    with _lock:
        entry = _sessions.get(session_id)
        if entry is None:
            return None
        expires_at, ctx = entry
        if now >= expires_at:
            del _sessions[session_id]
            return None
        return ctx


def set_root_intent(session_id: str, text: str) -> None:
    """Record the user's current root intent on an existing unexpired session context."""
    if not isinstance(session_id, str) or not session_id:
        return
    now = time.time()
    with _lock:
        entry = _sessions.get(session_id)
        if entry is None:
            return
        expires_at, ctx = entry
        if now >= expires_at:
            del _sessions[session_id]
            return
        ctx.root_intent = "" if text is None else str(text)


def mark_untrusted(
    session_id: str,
    entities: set[str],
    quarantined: bool,
    doc_id: str | None = None,
) -> None:
    """Mark an existing session as having seen untrusted content and record lower-case entities."""
    if not isinstance(session_id, str) or not session_id:
        return
    normalized_entities = {
        item.strip().lower()
        for item in (entities or set())
        if isinstance(item, str) and item.strip()
    }
    now = time.time()
    with _lock:
        entry = _sessions.get(session_id)
        if entry is None:
            return
        expires_at, ctx = entry
        if now >= expires_at:
            del _sessions[session_id]
            return
        ctx.untrusted_seen = True
        ctx.untrusted_entities.update(normalized_entities)
        if quarantined:
            marker = doc_id.strip() if isinstance(doc_id, str) and doc_id.strip() else "quarantined"
            ctx.quarantined_docs.append(marker)


def mark_tainted(session_id: str, reason: str) -> None:
    """Backward-compatible wrapper that marks a session untrusted via SessionContext."""
    if not isinstance(session_id, str) or not session_id:
        return
    quarantined = str(reason).strip().upper() == "INJECTION"
    now = time.time()
    with _lock:
        entry = _sessions.get(session_id)
        if entry is None or now >= entry[0]:
            # Create a role-less context so RBAC still fails closed for callers without /session.
            ctx = SessionContext(
                session_id=session_id,
                role="",
                canary=_generate_canary(),
            )
            _sessions[session_id] = (now + SESSION_TTL_SECONDS, ctx)
        else:
            ctx = entry[1]
        ctx.untrusted_seen = True
        if quarantined:
            ctx.quarantined_docs.append(str(reason))


def is_tainted(session_id: str) -> bool:
    """Backward-compatible wrapper returning True if the unexpired session has untrusted_seen."""
    ctx = get_context(session_id)
    return bool(ctx is not None and ctx.untrusted_seen)


def clear_sessions() -> None:
    """Remove all in-memory session contexts (intended for tests)."""
    with _lock:
        _sessions.clear()
