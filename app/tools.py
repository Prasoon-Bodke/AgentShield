"""Underlying tool implementations (invoked only via middleware)."""

from __future__ import annotations


def query_db(sql: str) -> list[dict]:
    """TODO (Member 2): Execute a validated read-only SQL query via database module."""
    raise NotImplementedError("TODO (Member 2): query_db is not implemented.")


def read_file(path: str) -> str:
    """TODO (Member 2): Re-check policies.resolve_safe_path and read up to 20000 chars."""
    raise NotImplementedError("TODO (Member 2): read_file is not implemented.")
