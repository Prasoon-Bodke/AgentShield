"""Keep-alive ping for Supabase free-tier PostgreSQL projects.

Connects using DATABASE_URL (agent_readonly role), runs ``SELECT 1``, and
exits 0 on success or non-zero on failure. Never prints credentials or DSNs.

Usage (run before the demo or from a scheduled job):
    python scripts/keepalive.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

try:
    import psycopg
except ImportError:  # pragma: no cover - allows import in minimal test envs
    psycopg = None  # type: ignore[assignment]

CONNECT_TIMEOUT_SECONDS = 5
STATEMENT_TIMEOUT_MS = 2000


def _read_database_url() -> str:
    """Return DATABASE_URL if configured and syntactically valid."""
    url = os.getenv("DATABASE_URL", "").strip()
    if not url:
        raise RuntimeError("DATABASE_URL is not configured.")
    if not (url.startswith("postgresql://") or url.startswith("postgres://")):
        raise RuntimeError("DATABASE_URL must use a postgresql:// or postgres:// scheme.")
    return url


def ping_database(connect_fn: Any | None = None) -> bool:
    """Run ``SELECT 1`` as the read-only role and return True on success."""
    if connect_fn is None:
        if psycopg is None:
            raise RuntimeError("psycopg is not installed.")
        connect_fn = psycopg.connect

    dsn = _read_database_url()
    try:
        with connect_fn(
            dsn,
            autocommit=False,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            prepare_threshold=None,
        ) as conn:
            conn.read_only = True
            with conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                cur.execute("SELECT 1")
                row = cur.fetchone()
            conn.rollback()
    except RuntimeError:
        raise
    except Exception:
        raise RuntimeError("Supabase keep-alive query failed.") from None

    if row is None or int(row[0]) != 1:
        raise RuntimeError("Supabase keep-alive returned an unexpected result.")
    return True


def main() -> int:
    """Load .env (if present) and execute the keep-alive check."""
    load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env")
    try:
        ping_database()
    except Exception as exc:
        print(f"KEEPALIVE FAIL: {exc}", file=sys.stderr)
        return 1
    print("KEEPALIVE OK: Supabase read-only role responded to SELECT 1.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
