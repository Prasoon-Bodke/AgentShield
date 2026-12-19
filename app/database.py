"""Read-only Supabase Postgres query helper (in-memory fake for skeleton)."""

from __future__ import annotations


class DatabaseError(Exception):
    """Raised when a database connection or query fails."""


def run_readonly_query(sql: str, max_rows: int = 50) -> list[dict]:
    """TODO (Member 3): Execute read-only SQL via DATABASE_URL with 5s timeout and row cap."""
    _ = sql
    fake_rows = [
        {
            "id": 1,
            "name": "Alice Demo",
            "city": "Bengaluru",
            "balance": 12500.00,
            "plan": "enterprise",
            "email_masked": "a***@example.com",
        }
    ]
    return fake_rows[:max_rows]
