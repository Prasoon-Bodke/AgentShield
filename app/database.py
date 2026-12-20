"""Read-only Supabase PostgreSQL query helper using psycopg 3."""

from __future__ import annotations

import math
import os
import re
from datetime import date, datetime, time
from decimal import Decimal
from typing import Any
from uuid import UUID

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover - allows import when driver is absent
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]

STATEMENT_TIMEOUT_MS = 5000
CONNECT_TIMEOUT_SECONDS = 5
DEFAULT_MAX_ROWS = 50
_SELECT_PREFIX_RE = re.compile(r"^SELECT\b", re.IGNORECASE)


class DatabaseError(Exception):
    """Raised when a database connection, validation, or query fails."""


def _get_database_url(role: str = "analyst") -> str:
    """Return a validated database URL for the given role without exposing its value."""
    if role == "analyst":
        env_var = "DATABASE_URL"
    elif role == "admin":
        env_var = "AGENT_ADMIN_DATABASE_URL"
    else:
        raise DatabaseError(f"Unsupported database role: {role!r}.")

    url = os.getenv(env_var, "").strip()
    if not url:
        raise DatabaseError(f"{env_var} is not configured.")
    if not (url.startswith("postgresql://") or url.startswith("postgres://")):
        raise DatabaseError(f"{env_var} must use a postgresql:// or postgres:// scheme.")
    return url


def _validate_max_rows(max_rows: int) -> int:
    """Ensure max_rows is a non-negative integer."""
    if isinstance(max_rows, bool) or not isinstance(max_rows, int):
        raise DatabaseError("max_rows must be an integer.")
    if max_rows < 0:
        raise DatabaseError("max_rows must not be negative.")
    return max_rows


def _strip_leading_comments(sql: str) -> str:
    """Strip leading whitespace, line comments (--), and block comments (/* ... */)."""
    i = 0
    length = len(sql)
    while i < length:
        if sql[i].isspace():
            i += 1
            continue
        if sql.startswith("--", i):
            newline = sql.find("\n", i + 2)
            if newline == -1:
                return ""
            i = newline + 1
            continue
        if sql.startswith("/*", i):
            end = sql.find("*/", i + 2)
            if end == -1:
                raise DatabaseError("Unterminated SQL comment.")
            i = end + 2
            continue
        break
    return sql[i:]


def _has_embedded_semicolon(sql: str) -> bool:
    """Return True if a semicolon appears outside quotes/comments before the end."""
    i = 0
    length = len(sql)
    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = False

    while i < length:
        ch = sql[i]
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if sql.startswith("*/", i):
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_single:
            if ch == "'":
                if i + 1 < length and sql[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == '"':
                if i + 1 < length and sql[i + 1] == '"':
                    i += 2
                    continue
                in_double = False
            i += 1
            continue
        if sql.startswith("--", i):
            in_line_comment = True
            i += 2
            continue
        if sql.startswith("/*", i):
            in_block_comment = True
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == ";":
            remainder = _strip_leading_comments(sql[i + 1 :])
            return bool(remainder)
        i += 1
    return False


def _ensure_single_select_sql(sql: str) -> str:
    """Apply a minimal defense-in-depth check allowing only a single SELECT statement.

    Relation/column/AST allowlist checks remain owned by app/policies.py:validate_sql.
    """
    if not isinstance(sql, str):
        raise DatabaseError("SQL query must be a string.")
    if "\x00" in sql:
        raise DatabaseError("SQL query contains invalid null bytes.")
    stripped = _strip_leading_comments(sql).strip()
    if not stripped:
        raise DatabaseError("SQL query must not be empty.")
    if not _SELECT_PREFIX_RE.match(stripped):
        raise DatabaseError("Only SELECT queries are permitted on the read-only connection.")
    if _has_embedded_semicolon(stripped):
        raise DatabaseError("Multiple SQL statements are not permitted.")
    return stripped


def _to_json_value(value: Any) -> Any:
    """Convert PostgreSQL Python values into JSON-serializable equivalents."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Decimal):
        if not value.is_finite():
            return None
        return float(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, (list, tuple)):
        return [_to_json_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _to_json_value(v) for k, v in value.items()}
    return str(value)


def _normalize_row(row: dict[str, Any]) -> dict[str, Any]:
    """Convert all column values in a result row to JSON-serializable values."""
    return {str(k): _to_json_value(v) for k, v in row.items()}


def _map_psycopg_error(exc: Exception) -> DatabaseError:
    """Map database driver exceptions to safe DatabaseError messages without leaking secrets."""
    errors = getattr(psycopg, "errors", None)
    if errors is not None:
        if isinstance(exc, getattr(errors, "QueryCanceled", ())):
            return DatabaseError(f"Database query timed out ({STATEMENT_TIMEOUT_MS}ms limit).")
        if isinstance(exc, getattr(errors, "InsufficientPrivilege", ())):
            return DatabaseError("Database permission denied for read-only role.")
        if isinstance(exc, getattr(errors, "ReadOnlySqlTransaction", ())):
            return DatabaseError("Write operations are forbidden on the read-only connection.")
    if psycopg is not None and isinstance(exc, getattr(psycopg, "OperationalError", ())):
        return DatabaseError("Could not connect to the database.")
    if psycopg is not None and isinstance(exc, getattr(psycopg, "Error", ())):
        return DatabaseError("Database query execution failed.")
    return DatabaseError("Unexpected database error occurred.")


def run_readonly_query(
    sql: str,
    max_rows: int = DEFAULT_MAX_ROWS,
    role: str = "analyst",
) -> list[dict[str, Any]]:
    """Execute a read-only SELECT query for role with a 5s timeout and row cap."""
    validated_max_rows = _validate_max_rows(max_rows)
    validated_sql = _ensure_single_select_sql(sql)
    database_url = _get_database_url(role)

    if validated_max_rows == 0:
        return []

    if psycopg is None:
        raise DatabaseError("PostgreSQL driver (psycopg) is not installed.")

    connect_options = (
        f"-c statement_timeout={STATEMENT_TIMEOUT_MS} "
        "-c default_transaction_read_only=on"
    )

    try:
        with psycopg.connect(
            database_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
            prepare_threshold=None,
            row_factory=dict_row,
            options=connect_options,
        ) as conn:
            try:
                conn.read_only = True
                with conn.cursor() as cur:
                    cur.execute("SELECT set_config('statement_timeout', %s, true)", (str(STATEMENT_TIMEOUT_MS),))
                    cur.execute("SET LOCAL transaction_read_only = on")
                    cur.execute(validated_sql)
                    raw_rows = cur.fetchmany(validated_max_rows)
            finally:
                try:
                    conn.rollback()
                except Exception:
                    pass
    except DatabaseError:
        raise
    except Exception as exc:
        raise _map_psycopg_error(exc) from None

    return [_normalize_row(dict(row)) for row in raw_rows]
