"""Underlying tool implementations (invoked only via middleware)."""

from __future__ import annotations

from app import database, ingest, policies

MAX_FILE_CHARS = 20000


def query_db(sql: str, role: str = "analyst") -> list[dict]:
    """Execute a validated read-only SQL query via database.run_readonly_query."""
    if role == "analyst":
        return database.run_readonly_query(sql)
    return database.run_readonly_query(sql, role=role)


def read_file(path: str, role: str = "analyst") -> str:
    """Re-verify path safety for role, read text or PDF via ingest.extract_text, and truncate."""
    safe_path = policies.resolve_safe_path(path, role)
    if safe_path is None:
        raise PermissionError(f"Access denied for path: {path!r}")
    if safe_path.suffix.lower() == ".pdf":
        content = ingest.extract_text(safe_path.read_bytes(), safe_path.name)
    else:
        content = safe_path.read_text(encoding="utf-8")
    return content[:MAX_FILE_CHARS]
