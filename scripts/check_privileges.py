"""Verify least-privilege PostgreSQL grants for agent_readonly and agent_writer."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover - allows import when driver is absent
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent
CONNECT_TIMEOUT_SECONDS = 10

TABLE_PRIVILEGES: tuple[str, ...] = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)
SEQUENCE_PRIVILEGES: tuple[str, ...] = ("USAGE", "SELECT", "UPDATE")

EXPECTED_ROLE_FLAGS: dict[str, bool] = {
    "rolcanlogin": True,
    "rolinherit": False,
    "rolsuper": False,
    "rolcreatedb": False,
    "rolcreaterole": False,
    "rolreplication": False,
    "rolbypassrls": False,
}

# Expected table/view privileges matching db/roles.sql.
ROLE_TABLE_EXPECTATIONS: dict[str, dict[str, frozenset[str]]] = {
    "agent_readonly": {
        "public.customers_safe": frozenset({"SELECT"}),
        "public.customers": frozenset(),
        "public.secrets": frozenset(),
        "public.security_events": frozenset(),
        "public.approvals": frozenset(),
        "public.documents": frozenset(),
    },
    "agent_writer": {
        "public.customers_safe": frozenset(),
        "public.customers": frozenset(),
        "public.secrets": frozenset(),
        "public.security_events": frozenset({"SELECT", "INSERT"}),
        "public.approvals": frozenset({"SELECT", "INSERT"}),
        "public.documents": frozenset({"SELECT", "INSERT"}),
    },
}

APPROVALS_UPDATE_ALLOWED_COLUMNS: tuple[str, ...] = (
    "status",
    "decided_by",
    "decided_at",
)
APPROVALS_UPDATE_DENIED_COLUMNS: tuple[str, ...] = (
    "approval_id",
    "event_id",
    "tool_name",
    "args",
    "role",
    "session_id",
    "user_message",
    "created_at",
)

IDENTITY_SEQUENCE_TARGETS: tuple[tuple[str, str], ...] = (
    ("public.customers", "id"),
    ("public.secrets", "id"),
)


class PrivilegeCheckError(Exception):
    """Raised when the privilege checker cannot connect or inspect catalogs."""


@dataclass(frozen=True)
class CheckResult:
    """Single privilege verification outcome."""

    name: str
    passed: bool
    detail: str


def _get_admin_database_url() -> str:
    """Return a validated ADMIN_DATABASE_URL without exposing its value."""
    url = os.getenv("ADMIN_DATABASE_URL", "").strip()
    if not url:
        raise PrivilegeCheckError("ADMIN_DATABASE_URL is not configured.")
    if not (url.startswith("postgresql://") or url.startswith("postgres://")):
        raise PrivilegeCheckError("ADMIN_DATABASE_URL must use a postgresql:// or postgres:// scheme.")
    return url


def _map_check_error(exc: Exception) -> PrivilegeCheckError:
    """Map database driver errors to safe messages without leaking credentials."""
    if psycopg is not None and isinstance(exc, getattr(psycopg, "OperationalError", ())):
        return PrivilegeCheckError("Could not connect to database for privilege verification.")
    if psycopg is not None and isinstance(exc, getattr(psycopg, "Error", ())):
        return PrivilegeCheckError(f"Privilege verification query failed ({type(exc).__name__}).")
    return PrivilegeCheckError(f"Unexpected error during privilege verification ({type(exc).__name__}).")


def _check_role_flags(cur: Any, role_name: str) -> tuple[bool, list[CheckResult]]:
    """Verify a role exists and matches all least-privilege role attributes."""
    cur.execute(
        """
        SELECT
            rolcanlogin,
            rolinherit,
            rolsuper,
            rolcreatedb,
            rolcreaterole,
            rolreplication,
            rolbypassrls
        FROM pg_roles
        WHERE rolname = %s
        """,
        (role_name,),
    )
    row = cur.fetchone()
    if row is None:
        return False, [CheckResult(f"role:{role_name}:exists", False, "role does not exist")]

    results = [CheckResult(f"role:{role_name}:exists", True, "exists")]
    for flag, expected in EXPECTED_ROLE_FLAGS.items():
        actual = bool(row[flag])
        results.append(
            CheckResult(
                f"role:{role_name}:{flag}",
                actual == expected,
                f"expected={expected}, actual={actual}",
            )
        )
    return True, results


def _check_db_and_schema(cur: Any, role_name: str) -> list[CheckResult]:
    """Verify CONNECT on current DB, USAGE on public, and NO CREATE on public."""
    cur.execute(
        """
        SELECT
            has_database_privilege(%s, current_database(), 'CONNECT') AS db_connect,
            has_schema_privilege(%s, 'public', 'USAGE') AS schema_usage,
            has_schema_privilege(%s, 'public', 'CREATE') AS schema_create
        """,
        (role_name, role_name, role_name),
    )
    row = cur.fetchone()
    return [
        CheckResult(
            f"db:{role_name}:CONNECT",
            bool(row["db_connect"]) is True,
            f"expected=True, actual={bool(row['db_connect'])}",
        ),
        CheckResult(
            f"schema:{role_name}:public:USAGE",
            bool(row["schema_usage"]) is True,
            f"expected=True, actual={bool(row['schema_usage'])}",
        ),
        CheckResult(
            f"schema:{role_name}:public:CREATE",
            bool(row["schema_create"]) is False,
            f"expected=False, actual={bool(row['schema_create'])}",
        ),
    ]


def _check_table_privileges(
    cur: Any,
    role_name: str,
    table_name: str,
    expected_allowed: frozenset[str],
) -> list[CheckResult]:
    """Check all standard table/view privileges for a role."""
    cur.execute("SELECT to_regclass(%s) AS reg", (table_name,))
    exists_row = cur.fetchone()
    if exists_row is None or exists_row["reg"] is None:
        return [
            CheckResult(
                f"object:{table_name}:exists",
                False,
                "table/view does not exist",
            )
        ]

    results: list[CheckResult] = []
    for priv in TABLE_PRIVILEGES:
        cur.execute(
            "SELECT has_table_privilege(%s, %s, %s) AS allowed",
            (role_name, table_name, priv),
        )
        actual = bool(cur.fetchone()["allowed"])
        expected = priv in expected_allowed
        results.append(
            CheckResult(
                f"table:{role_name}:{table_name}:{priv}",
                actual == expected,
                f"expected={expected}, actual={actual}",
            )
        )
    return results


def _check_approvals_column_updates(cur: Any) -> list[CheckResult]:
    """Verify agent_writer can UPDATE only status, decided_by, and decided_at on approvals."""
    cur.execute("SELECT to_regclass('public.approvals') AS reg")
    exists_row = cur.fetchone()
    if exists_row is None or exists_row["reg"] is None:
        return [CheckResult("object:public.approvals:exists", False, "table does not exist")]

    results: list[CheckResult] = []
    for col in APPROVALS_UPDATE_ALLOWED_COLUMNS:
        cur.execute(
            "SELECT has_column_privilege('agent_writer', 'public.approvals', %s, 'UPDATE') AS allowed",
            (col,),
        )
        actual = bool(cur.fetchone()["allowed"])
        results.append(
            CheckResult(
                f"column:agent_writer:public.approvals.{col}:UPDATE",
                actual is True,
                f"expected=True, actual={actual}",
            )
        )
    for col in APPROVALS_UPDATE_DENIED_COLUMNS:
        cur.execute(
            "SELECT has_column_privilege('agent_writer', 'public.approvals', %s, 'UPDATE') AS allowed",
            (col,),
        )
        actual = bool(cur.fetchone()["allowed"])
        results.append(
            CheckResult(
                f"column:agent_writer:public.approvals.{col}:UPDATE",
                actual is False,
                f"expected=False, actual={actual}",
            )
        )
    return results


def _check_sequence_privileges(cur: Any, role_name: str) -> list[CheckResult]:
    """Verify neither agent role has privileges on customers/secrets identity sequences."""
    results: list[CheckResult] = []
    for table_name, column_name in IDENTITY_SEQUENCE_TARGETS:
        cur.execute(
            "SELECT pg_get_serial_sequence(%s, %s) AS seq_name",
            (table_name, column_name),
        )
        seq_row = cur.fetchone()
        seq_name = None if seq_row is None else seq_row["seq_name"]
        if not seq_name:
            results.append(
                CheckResult(
                    f"sequence:{table_name}.{column_name}:exists",
                    False,
                    "identity sequence not found",
                )
            )
            continue

        for priv in SEQUENCE_PRIVILEGES:
            cur.execute(
                "SELECT has_sequence_privilege(%s, %s, %s) AS allowed",
                (role_name, seq_name, priv),
            )
            actual = bool(cur.fetchone()["allowed"])
            results.append(
                CheckResult(
                    f"sequence:{role_name}:{seq_name}:{priv}",
                    actual is False,
                    f"expected=False, actual={actual}",
                )
            )
    return results


def run_privilege_checks(database_url: str | None = None) -> list[CheckResult]:
    """Inspect PostgreSQL catalogs read-only and verify all least-privilege checks."""
    if psycopg is None:
        raise PrivilegeCheckError("PostgreSQL driver (psycopg) is not installed.")

    admin_url = database_url.strip() if database_url is not None else _get_admin_database_url()
    if not admin_url:
        raise PrivilegeCheckError("ADMIN_DATABASE_URL is not configured.")
    if not (admin_url.startswith("postgresql://") or admin_url.startswith("postgres://")):
        raise PrivilegeCheckError("ADMIN_DATABASE_URL must use a postgresql:// or postgres:// scheme.")

    results: list[CheckResult] = []
    try:
        with psycopg.connect(
            admin_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
            row_factory=dict_row,
        ) as conn:
            try:
                conn.read_only = True
                with conn.cursor() as cur:
                    for role_name, table_expectations in ROLE_TABLE_EXPECTATIONS.items():
                        exists, flag_results = _check_role_flags(cur, role_name)
                        results.extend(flag_results)
                        if not exists:
                            continue

                        results.extend(_check_db_and_schema(cur, role_name))
                        for table_name, allowed_privs in table_expectations.items():
                            results.extend(
                                _check_table_privileges(cur, role_name, table_name, allowed_privs)
                            )
                        if role_name == "agent_writer":
                            results.extend(_check_approvals_column_updates(cur))
                        results.extend(_check_sequence_privileges(cur, role_name))
            finally:
                try:
                    conn.rollback()
                except Exception:
                    pass
    except PrivilegeCheckError:
        raise
    except Exception as exc:
        raise _map_check_error(exc) from None

    return results


def main() -> int:
    """CLI entrypoint printing PASS/FAIL for each privilege check."""
    load_dotenv(dotenv_path=REPO_ROOT / ".env")
    try:
        results = run_privilege_checks()
    except PrivilegeCheckError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    passed = 0
    failed = 0
    for result in results:
        status = "PASS" if result.passed else "FAIL"
        print(f"[{status}] {result.name} ({result.detail})")
        if result.passed:
            passed += 1
        else:
            failed += 1

    print(f"Summary: {passed} passed, {failed} failed ({len(results)} total checks).")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
