"""Initialize Supabase PostgreSQL schema, views, roles, and seed data."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Sequence

from dotenv import load_dotenv

try:
    import psycopg
except ImportError:  # pragma: no cover - allows import when driver is absent
    psycopg = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent
CONNECT_TIMEOUT_SECONDS = 10
SQL_FILES: tuple[str, ...] = (
    "db/schema.sql",
    "db/views.sql",
    "db/roles.sql",
    "db/seed.sql",
)


class InitDbError(Exception):
    """Raised when database initialization fails safely without leaking credentials."""


def _get_admin_database_url() -> str:
    """Return a validated ADMIN_DATABASE_URL without exposing its value."""
    url = os.getenv("ADMIN_DATABASE_URL", "").strip()
    if not url:
        raise InitDbError("ADMIN_DATABASE_URL is not configured.")
    if not (url.startswith("postgresql://") or url.startswith("postgres://")):
        raise InitDbError("ADMIN_DATABASE_URL must use a postgresql:// or postgres:// scheme.")
    return url


def _load_sql_scripts(
    repo_root: Path,
    sql_files: Sequence[str] = SQL_FILES,
) -> list[tuple[str, str]]:
    """Read SQL files in execution order and ensure each exists and is non-empty."""
    scripts: list[tuple[str, str]] = []
    for rel_path in sql_files:
        path = repo_root / rel_path
        if not path.is_file():
            raise InitDbError(f"Required SQL file not found: {rel_path}")
        content = path.read_text(encoding="utf-8").strip()
        if not content:
            raise InitDbError(f"Required SQL file is empty: {rel_path}")
        scripts.append((rel_path, content))
    return scripts


def _map_init_error(exc: Exception, step: str) -> InitDbError:
    """Map database driver exceptions to safe messages without leaking credentials."""
    sqlstate = getattr(exc, "sqlstate", None)
    suffix = f" (SQLSTATE {sqlstate})" if isinstance(sqlstate, str) and sqlstate else ""
    if psycopg is not None and isinstance(exc, getattr(psycopg, "OperationalError", ())):
        return InitDbError(f"Could not connect to database during {step}{suffix}.")
    if psycopg is not None and isinstance(exc, getattr(psycopg, "Error", ())):
        return InitDbError(f"SQL execution failed during {step} ({type(exc).__name__}){suffix}.")
    return InitDbError(f"Unexpected error during {step} ({type(exc).__name__}).")


def _discover_migrations(repo_root: Path) -> list[str]:
    """Return sorted relative paths of SQL migrations under db/migrations/."""
    migrations_dir = repo_root / "db" / "migrations"
    if not migrations_dir.is_dir():
        return []
    return [
        f"db/migrations/{path.name}"
        for path in sorted(migrations_dir.glob("*.sql"))
        if path.is_file()
    ]


def init_database(
    database_url: str | None = None,
    repo_root: Path | None = None,
    sql_files: Sequence[str] | None = None,
) -> list[str]:
    """Execute schema, views, roles, seed, and migration SQL files inside a single transaction.

    Returns the list of relative SQL file paths applied successfully.
    """
    root = repo_root if repo_root is not None else REPO_ROOT
    if sql_files is None:
        ordered_files: list[str] = [*SQL_FILES, *_discover_migrations(root)]
    else:
        ordered_files = list(sql_files)
    scripts = _load_sql_scripts(root, ordered_files)

    if psycopg is None:
        raise InitDbError("PostgreSQL driver (psycopg) is not installed.")

    admin_url = database_url.strip() if database_url is not None else _get_admin_database_url()
    if not admin_url:
        raise InitDbError("ADMIN_DATABASE_URL is not configured.")
    if not (admin_url.startswith("postgresql://") or admin_url.startswith("postgres://")):
        raise InitDbError("ADMIN_DATABASE_URL must use a postgresql:// or postgres:// scheme.")

    applied: list[str] = []
    current_step = "connect"
    total = len(scripts)

    try:
        with psycopg.connect(
            admin_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
        ) as conn:
            try:
                with conn.cursor() as cur:
                    for index, (rel_path, sql_text) in enumerate(scripts, start=1):
                        current_step = rel_path
                        print(f"[{index}/{total}] Applying {rel_path}...")
                        # Call execute without params so psycopg 3 uses simple query protocol
                        # for multi-statement SQL scripts (including DO $$ ... $$ blocks).
                        cur.execute(sql_text)
                        applied.append(rel_path)
                        print(f"[{index}/{total}] OK: {rel_path}")
                current_step = "commit"
                conn.commit()
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise
    except InitDbError:
        raise
    except Exception as exc:
        raise _map_init_error(exc, current_step) from None

    return applied


def main() -> int:
    """CLI entrypoint for initializing the AgentShield PostgreSQL database."""
    load_dotenv(dotenv_path=REPO_ROOT / ".env")
    try:
        applied = init_database()
    except InitDbError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"Database initialization completed ({len(applied)} scripts applied).")
    print(
        "Note: db/roles.sql does not set passwords. Ensure passwords for "
        "agent_readonly and agent_writer are configured separately to match "
        "DATABASE_URL and AUDIT_DATABASE_URL."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
