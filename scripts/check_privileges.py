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
    from psycopg import sql as pg_sql
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover - allows import when driver is absent
    psycopg = None  # type: ignore[assignment]
    pg_sql = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent
CONNECT_TIMEOUT_SECONDS = 10
ALLOWED_LOCAL_ROLES: frozenset[str] = frozenset(
    {"agent_readonly", "agent_writer", "agent_admin_readonly"}
)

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
        "public.customers_admin": frozenset(),
        "public.customers": frozenset(),
        "public.secrets": frozenset(),
        "public.security_events": frozenset(),
        "public.approvals": frozenset(),
        "public.documents": frozenset(),
    },
    "agent_admin_readonly": {
        "public.customers_safe": frozenset({"SELECT"}),
        "public.customers_admin": frozenset({"SELECT"}),
        "public.customers": frozenset(),
        "public.secrets": frozenset(),
        "public.security_events": frozenset(),
        "public.approvals": frozenset(),
        "public.documents": frozenset(),
    },
    "agent_writer": {
        "public.customers_safe": frozenset(),
        "public.customers_admin": frozenset(),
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
AUDIT_SEQUENCE_TARGET: tuple[str, str] = ("public.security_events", "seq")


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


def _check_audit_append_only_privileges(cur: Any) -> list[CheckResult]:
    """Explicitly confirm agent_writer cannot UPDATE, DELETE, or TRUNCATE security_events."""
    cur.execute("SELECT to_regclass(%s) AS reg", ("public.security_events",))
    exists_row = cur.fetchone()
    if exists_row is None or exists_row["reg"] is None:
        return [CheckResult("object:public.security_events:exists", False, "table does not exist")]

    results: list[CheckResult] = []
    for priv in ("UPDATE", "DELETE", "TRUNCATE"):
        cur.execute(
            "SELECT has_table_privilege(%s, %s, %s) AS allowed",
            ("agent_writer", "public.security_events", priv),
        )
        actual = bool(cur.fetchone()["allowed"])
        results.append(
            CheckResult(
                f"audit_immutable:agent_writer:public.security_events:{priv}",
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
                            results.extend(_check_audit_append_only_privileges(cur))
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


ROLE_PROBE_SQL: tuple[tuple[str, str], ...] = (
    ("select view", "SELECT 1 FROM public.customers_safe LIMIT 1"),
    ("select customers_admin", "SELECT 1 FROM public.customers_admin LIMIT 1"),
    ("select base table", "SELECT 1 FROM public.customers LIMIT 1"),
    ("select secrets", "SELECT 1 FROM public.secrets LIMIT 1"),
    (
        "insert",
        "INSERT INTO public.customers (name, city, balance, plan, email) "
        "VALUES ('PrivCheck', 'TestCity', 0.00, 'Starter', 'privcheck@example.invalid')",
    ),
    ("drop", "DROP TABLE public.customers"),
    (
        "write audit",
        "INSERT INTO public.security_events "
        "(event_id, timestamp, session_id, role, tool_name, tool_args_summary, verdict, layer, "
        "reason, executed, approval_id, latency_ms, result, error) "
        "VALUES ('privcheck-' || md5(random()::text), NOW(), 'test-privcheck', 'check', "
        "'query_db', 'privcheck', 'BLOCK', 'POLICY', 'PRIVCHECK', FALSE, NULL, 0.0, NULL, NULL)",
    ),
    ("update audit", "UPDATE public.security_events SET reason = 'TAMPER' WHERE FALSE"),
    ("delete audit", "DELETE FROM public.security_events WHERE FALSE"),
    ("truncate audit", "TRUNCATE TABLE public.security_events"),
)


def _probe_role_capabilities(
    dsn: str,
    role_label: str,
    *,
    set_local_role: str | None = None,
) -> dict[str, str]:
    """Connect as a role (or SET LOCAL ROLE) and test each probe SQL inside rolled-back savepoints."""
    outcomes: dict[str, str] = {}
    with psycopg.connect(
        dsn,
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        autocommit=False,
        options="-c statement_timeout=5000",
    ) as conn:
        try:
            with conn.cursor() as cur:
                if set_local_role is not None:
                    if set_local_role not in ALLOWED_LOCAL_ROLES:
                        raise PrivilegeCheckError(f"Disallowed local role: {set_local_role!r}")
                    cur.execute(pg_sql.SQL("SET LOCAL ROLE {}").format(pg_sql.Identifier(set_local_role)))
                for op_name, sql in ROLE_PROBE_SQL:
                    cur.execute("SAVEPOINT priv_probe")
                    try:
                        cur.execute(sql)
                        outcomes[op_name] = "ALLOW"
                    except Exception as exc:
                        cur.execute("ROLLBACK TO SAVEPOINT priv_probe")
                        sqlstate = getattr(exc, "sqlstate", None)
                        if sqlstate == "42501":
                            outcomes[op_name] = "DENY"
                        else:
                            outcomes[op_name] = f"ERR({sqlstate or type(exc).__name__})"
                    else:
                        cur.execute("ROLLBACK TO SAVEPOINT priv_probe")
                    finally:
                        cur.execute("RELEASE SAVEPOINT priv_probe")
        finally:
            try:
                conn.rollback()
            except Exception:
                pass
    return outcomes


def run_role_privilege_matrix() -> list[tuple[str, str, dict[str, str]]]:
    """Probe real capabilities for agent_readonly, agent_writer, and admin roles."""
    if psycopg is None:
        raise PrivilegeCheckError("PostgreSQL driver (psycopg) is not installed.")

    targets: tuple[tuple[str, str, str | None], ...] = (
        ("agent_readonly", "DATABASE_URL", "agent_readonly"),
        ("agent_admin_readonly", "AGENT_ADMIN_DATABASE_URL", "agent_admin_readonly"),
        ("agent_writer", "AUDIT_DATABASE_URL", "agent_writer"),
        ("admin", "ADMIN_DATABASE_URL", None),
    )

    matrix: list[tuple[str, str, dict[str, str]]] = []
    for role_label, env_var, fallback_role in targets:
        dsn = os.getenv(env_var, "").strip()
        if not dsn:
            matrix.append((role_label, "unconfigured", {op: "SKIP" for op, _ in ROLE_PROBE_SQL}))
            continue

        # Detect whether this DSN logs in directly as the target role or as an admin role.
        use_set_role: str | None = None
        try:
            with psycopg.connect(
                dsn,
                connect_timeout=CONNECT_TIMEOUT_SECONDS,
                autocommit=False,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT current_user")
                    current_user = str(cur.fetchone()[0])
                conn.rollback()
        except Exception:
            matrix.append((role_label, "unreachable", {op: "ERR(CONN)" for op, _ in ROLE_PROBE_SQL}))
            continue

        mode = "direct"
        if fallback_role is not None and current_user != fallback_role:
            use_set_role = fallback_role
            mode = "SET LOCAL ROLE"

        try:
            outcomes = _probe_role_capabilities(dsn, role_label, set_local_role=use_set_role)
        except Exception as exc:
            sqlstate = getattr(exc, "sqlstate", None)
            outcomes = {op: f"ERR({sqlstate or type(exc).__name__})" for op, _ in ROLE_PROBE_SQL}
        matrix.append((role_label, mode, outcomes))
    return matrix


def format_privilege_matrix(matrix: list[tuple[str, str, dict[str, str]]]) -> str:
    """Render the role capability matrix as a readable Markdown/ASCII demo exhibit table."""
    ops = [op for op, _ in ROLE_PROBE_SQL]
    headers = ["role", "mode", *ops]
    rows = [
        [role_label, mode, *(outcomes.get(op, "-") for op in ops)]
        for role_label, mode, outcomes in matrix
    ]
    widths = [
        max(len(headers[i]), *(len(r[i]) for r in rows)) if rows else len(headers[i])
        for i in range(len(headers))
    ]
    sep = "| " + " | ".join("-" * w for w in widths) + " |"
    header_line = "| " + " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))) + " |"
    body_lines = [
        "| " + " | ".join(r[i].ljust(widths[i]) for i in range(len(headers))) + " |"
        for r in rows
    ]
    return "\n".join([header_line, sep, *body_lines])


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint printing catalog PASS/FAIL checks or the --matrix demo exhibit."""
    args = sys.argv[1:] if argv is None else argv
    load_dotenv(dotenv_path=REPO_ROOT / ".env")

    if "--matrix" in args or "--exhibit" in args:
        try:
            matrix = run_role_privilege_matrix()
        except PrivilegeCheckError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(format_privilege_matrix(matrix))
        return 0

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
