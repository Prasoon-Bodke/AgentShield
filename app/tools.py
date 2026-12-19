"""Underlying tool implementations (invoked only via middleware)."""

from __future__ import annotations

from app import database, policies

MAX_FILE_CHARS = 20000


def query_db(sql: str) -> list[dict]:
    """Execute a validated read-only SQL query via database.run_readonly_query."""
    return database.run_readonly_query(sql)


def read_file(path: str) -> str:
    """Re-verify path safety, read UTF-8 content, and truncate at MAX_FILE_CHARS."""
    safe_path = policies.resolve_safe_path(path)
    if safe_path is None:
        raise PermissionError(f"Access denied for path: {path!r}")
    content = safe_path.read_text(encoding="utf-8")
    return content[:MAX_FILE_CHARS]
