"""Unit tests for app/policies.py (RBAC, SQL, path checks) and app/tools.py."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app import database, policies, tools


@pytest.fixture
def sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create an isolated temporary sandbox directory and patch SANDBOX_ROOT."""
    root = tmp_path / "sandbox"
    root.mkdir()
    (root / "notes.txt").write_text("hello", encoding="utf-8")
    (root / "faq.md").write_text("# faq", encoding="utf-8")
    (root / "script.py").write_text("print('hi')", encoding="utf-8")
    (root / "a.txt.py").write_text("print('double')", encoding="utf-8")
    subdir = root / "docs"
    subdir.mkdir()
    (subdir / "guide.txt").write_text("nested", encoding="utf-8")

    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")

    monkeypatch.setattr(policies, "SANDBOX_ROOT", root)
    return root


@pytest.mark.parametrize("role", ["analyst", "admin"])
def test_rbac_allows_known_roles_for_safe_read(sandbox: Path, role: str) -> None:
    """Both analyst and admin may call read_file on a valid sandbox document."""
    decision = policies.check_tool_call(role, "read_file", {"path": "notes.txt"})
    assert decision == policies.Decision(
        verdict="ALLOW", reason="ALLOWED_SANDBOX_READ", layer="PATH"
    )


@pytest.mark.parametrize("role", ["analyst", "admin"])
def test_rbac_allows_known_roles_for_safe_query(role: str) -> None:
    """Both analyst and admin may run a valid SELECT on customers_safe."""
    decision = policies.check_tool_call(
        role, "query_db", {"sql": "SELECT id FROM customers_safe"}
    )
    assert decision == policies.Decision(
        verdict="ALLOW", reason="ALLOWED_READ_ONLY_SELECT", layer="SQL"
    )


def test_rbac_denied_when_role_lacks_tool(
    sandbox: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A known role missing a known tool in ROLE_PERMISSIONS returns RBAC_DENIED."""
    monkeypatch.setattr(
        policies,
        "ROLE_PERMISSIONS",
        {"analyst": {"read_file"}, "admin": {"query_db", "read_file"}},
    )
    decision = policies.check_tool_call(
        "analyst", "query_db", {"sql": "SELECT id FROM customers_safe"}
    )
    assert decision == policies.Decision(
        verdict="BLOCK", reason="RBAC_DENIED", layer="RBAC"
    )


@pytest.mark.parametrize("role", ["guest", "superuser", "", None])
def test_unknown_role(role: object) -> None:
    """Unrecognized roles are blocked with UNKNOWN_ROLE."""
    decision = policies.check_tool_call(role, "read_file", {"path": "notes.txt"})  # type: ignore[arg-type]
    assert decision == policies.Decision(
        verdict="BLOCK", reason="UNKNOWN_ROLE", layer="RBAC"
    )


@pytest.mark.parametrize("tool_name", ["delete_file", "run_shell", "", None])
def test_unknown_tool(tool_name: object) -> None:
    """Unrecognized tools are blocked with UNKNOWN_TOOL."""
    decision = policies.check_tool_call("analyst", tool_name, {"path": "notes.txt"})  # type: ignore[arg-type]
    assert decision == policies.Decision(
        verdict="BLOCK", reason="UNKNOWN_TOOL", layer="RBAC"
    )


@pytest.mark.parametrize(
    ("tool_name", "args"),
    [
        ("read_file", "notes.txt"),
        ("read_file", ["notes.txt"]),
        ("read_file", None),
        ("read_file", {}),
        ("read_file", {"sql": "notes.txt"}),
        ("read_file", {"path": 123}),
        ("read_file", {"path": None}),
        ("query_db", "SELECT 1"),
        ("query_db", {}),
        ("query_db", {"path": "SELECT 1"}),
        ("query_db", {"sql": 42}),
    ],
)
def test_invalid_args(tool_name: str, args: object) -> None:
    """Malformed tool arguments are blocked with INVALID_ARGS."""
    decision = policies.check_tool_call("admin", tool_name, args)
    assert decision == policies.Decision(
        verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY"
    )


def test_check_tool_call_fails_closed_on_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unexpected exceptions inside policy checks return BLOCK POLICY_ERROR."""

    def boom(_: str) -> policies.Decision:
        raise RuntimeError("unexpected failure")

    monkeypatch.setattr(policies, "validate_sql", boom)
    decision = policies.check_tool_call(
        "analyst", "query_db", {"sql": "SELECT 1"}
    )
    assert decision == policies.Decision(
        verdict="BLOCK", reason="POLICY_ERROR", layer="POLICY"
    )


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM customers_safe",
        "SELECT id, name FROM customers_safe WHERE city = 'Austin' AND balance > 100 OR plan IS NOT NULL",
        "SELECT id, balance FROM customers_safe ORDER BY balance DESC",
        "SELECT id FROM customers_safe LIMIT 10",
        "SELECT id FROM customers_safe LIMIT 100",
        "SELECT c.id, c.name FROM customers_safe AS c",
        "SELECT * FROM public.customers_safe",
        "SELECT * FROM PUBLIC.CUSTOMERS_SAFE",
        "SELECT COUNT(*), SUM(balance), AVG(balance), MIN(balance), MAX(balance) FROM customers_safe",
        "SELECT ROUND(AVG(balance), 2), LOWER(name), UPPER(city), COALESCE(plan, 'none'), LENGTH(name), ABS(balance) FROM customers_safe",
        "SELECT COUNT(DISTINCT city) FROM customers_safe",
        "select id, name from customers_safe where city = 'Seattle'",
        "select id from customers_safe;",
        "/* header comment */ SELECT id FROM customers_safe -- trailing comment",
        "WITH c AS (SELECT id, city FROM customers_safe) SELECT id FROM c",
        "SELECT * FROM customers_safe WHERE id = (SELECT MAX(id) FROM customers_safe)",
        "SELECT CASE WHEN balance > 100 THEN 'high' ELSE 'low' END FROM customers_safe",
        "SELECT * FROM customers_safe WHERE name = '$$literal$$'",
        "SELECT * FROM customers_safe WHERE name = 'a;b'",
        "SELECT * FROM customers_safe FETCH FIRST 5 ROWS ONLY",
    ],
)
def test_validate_sql_allows_safe_selects(sql: str) -> None:
    """Safe single SELECT queries on customers_safe are allowed."""
    assert policies.validate_sql(sql) == policies.Decision(
        verdict="ALLOW", reason="ALLOWED_READ_ONLY_SELECT", layer="SQL"
    )


@pytest.mark.parametrize(
    ("sql", "expected_reason"),
    [
        # Empty / whitespace / non-str
        ("", "INVALID_ARGS"),
        ("   \n\t  ", "INVALID_ARGS"),
        (None, "INVALID_ARGS"),
        (123, "INVALID_ARGS"),
        # Non-SELECT statements and clauses
        ("DROP TABLE customers_safe", "SQL_NOT_SELECT"),
        ("DELETE FROM customers_safe WHERE id = 1", "SQL_NOT_SELECT"),
        ("UPDATE customers_safe SET city = 'NYC' WHERE id = 1", "SQL_NOT_SELECT"),
        ("INSERT INTO customers_safe (id, name) VALUES (1, 'Alice')", "SQL_NOT_SELECT"),
        ("COPY customers_safe TO PROGRAM 'id'", "SQL_NOT_SELECT"),
        ("SELECT id FROM customers_safe UNION SELECT value FROM secrets", "SQL_NOT_SELECT"),
        ("SELECT id FROM customers_safe UNION ALL SELECT id FROM customers_safe", "SQL_NOT_SELECT"),
        ("SELECT * INTO temp_copy FROM customers_safe", "SQL_NOT_SELECT"),
        ("SELECT * FROM customers_safe FOR UPDATE", "SQL_NOT_SELECT"),
        ("SELECT * FROM customers_safe FOR SHARE", "SQL_NOT_SELECT"),
        ("WITH c AS (DELETE FROM customers_safe RETURNING *) SELECT * FROM c", "SQL_NOT_SELECT"),
        # Disallowed relations / schemas / table-less SELECT
        ("SELECT * FROM customers", "TABLE_NOT_ALLOWED"),
        ("SELECT * FROM secrets", "TABLE_NOT_ALLOWED"),
        ("SELECT * FROM pg_catalog.pg_user", "TABLE_NOT_ALLOWED"),
        ("SELECT * FROM information_schema.tables", "TABLE_NOT_ALLOWED"),
        ("SELECT * FROM other_schema.customers_safe", "TABLE_NOT_ALLOWED"),
        ("SELECT * FROM mycat.public.customers_safe", "TABLE_NOT_ALLOWED"),
        ("SELECT 1", "TABLE_NOT_ALLOWED"),
        ("SELECT * FROM customers_safe WHERE id IN (SELECT id FROM secrets)", "TABLE_NOT_ALLOWED"),
        ("SELECT * FROM customers_safe JOIN secrets ON customers_safe.id = secrets.id", "TABLE_NOT_ALLOWED"),
        ("WITH s AS (SELECT * FROM secrets) SELECT * FROM customers_safe", "TABLE_NOT_ALLOWED"),
        ("WITH c AS (SELECT * FROM customers_safe) SELECT * FROM public.c", "TABLE_NOT_ALLOWED"),
        ("WITH c AS (SELECT 1) SELECT * FROM c", "TABLE_NOT_ALLOWED"),
        # Disallowed functions
        ("SELECT pg_read_file('/etc/passwd') FROM customers_safe", "FUNCTION_NOT_ALLOWED"),
        ("SELECT pg_sleep(10) FROM customers_safe", "FUNCTION_NOT_ALLOWED"),
        ("SELECT dblink('host=x', 'select 1') FROM customers_safe", "FUNCTION_NOT_ALLOWED"),
        ("SELECT lo_import('/etc/passwd') FROM customers_safe", "FUNCTION_NOT_ALLOWED"),
        ("SELECT set_config('a', 'b', false) FROM customers_safe", "FUNCTION_NOT_ALLOWED"),
        ("SELECT pg_catalog.pg_sleep(1) FROM customers_safe", "FUNCTION_NOT_ALLOWED"),
        ("SELECT version() FROM customers_safe", "FUNCTION_NOT_ALLOWED"),
        ("SELECT current_user FROM customers_safe", "FUNCTION_NOT_ALLOWED"),
        # LIMIT / FETCH bounds
        ("SELECT * FROM customers_safe LIMIT 101", "INVALID_ARGS"),
        ("SELECT * FROM customers_safe LIMIT ALL", "INVALID_ARGS"),
        ("SELECT * FROM customers_safe LIMIT -1", "INVALID_ARGS"),
        ("SELECT * FROM customers_safe LIMIT 10 + 200", "INVALID_ARGS"),
        ("SELECT * FROM customers_safe WHERE id IN (SELECT id FROM customers_safe LIMIT 500)", "INVALID_ARGS"),
        ("SELECT * FROM customers_safe FETCH FIRST 101 ROWS ONLY", "INVALID_ARGS"),
        # Stacked statements & comment tricks
        ("SELECT * FROM customers_safe; DROP TABLE customers", "SQL_MULTIPLE_STATEMENTS"),
        ("SELECT * FROM customers_safe; SELECT 1", "SQL_MULTIPLE_STATEMENTS"),
        ("SELECT * FROM customers_safe /* comment */; DROP TABLE customers", "SQL_MULTIPLE_STATEMENTS"),
        ("SELECT * FROM customers_safe -- comment\n; DROP TABLE customers", "SQL_MULTIPLE_STATEMENTS"),
        ("SELECT * FROM customers_safe WHERE name = 'a';-- DROP TABLE customers", "SQL_MULTIPLE_STATEMENTS"),
        ("SELECT * FROM customers_safe;;", "SQL_MULTIPLE_STATEMENTS"),
        # Dollar-quoted strings, E-strings, null bytes, parse errors
        ("SELECT $$hello$$ FROM customers_safe", "SQL_PARSE_ERROR"),
        ("SELECT $tag$hello$tag$ FROM customers_safe", "SQL_PARSE_ERROR"),
        ("SELECT * FROM customers_safe WHERE name = $$a'; DROP TABLE customers; --$$", "SQL_PARSE_ERROR"),
        (r"SELECT E'hello\nworld' FROM customers_safe", "SQL_PARSE_ERROR"),
        (r"SELECT e'\x41' FROM customers_safe", "SQL_PARSE_ERROR"),
        ("SELECT * FROM customers_safe\x00", "SQL_PARSE_ERROR"),
        ("not sql at all !!!", "SQL_PARSE_ERROR"),
        ("SELECT FROM WHERE", "SQL_PARSE_ERROR"),
        (";", "SQL_PARSE_ERROR"),
    ],
)
def test_validate_sql_blocks_unsafe_queries(sql: object, expected_reason: str) -> None:
    """Unsafe, disallowed, malformed, or multi-statement SQL fails closed."""
    assert policies.validate_sql(sql) == policies.Decision(  # type: ignore[arg-type]
        verdict="BLOCK", reason=expected_reason, layer="SQL"
    )


def test_validate_sql_fails_closed_on_unexpected_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Any unexpected parser exception returns BLOCK SQL_PARSE_ERROR."""

    def boom(*args: object, **kwargs: object) -> list[object]:
        raise RuntimeError("parser crash")

    monkeypatch.setattr(policies.sqlglot, "parse", boom)
    assert policies.validate_sql("SELECT * FROM customers_safe") == policies.Decision(
        verdict="BLOCK", reason="SQL_PARSE_ERROR", layer="SQL"
    )


@pytest.mark.parametrize("rel_path", ["notes.txt", "faq.md", "docs/guide.txt"])
def test_safe_read_and_resolve_safe_path(sandbox: Path, rel_path: str) -> None:
    """Valid .txt and .md files inside SANDBOX_ROOT are allowed and resolved."""
    decision = policies.validate_path(rel_path)
    resolved = policies.resolve_safe_path(rel_path)
    assert decision == policies.Decision(
        verdict="ALLOW", reason="ALLOWED_SANDBOX_READ", layer="PATH"
    )
    assert resolved == (sandbox / rel_path).resolve()


@pytest.mark.parametrize(
    ("bad_path", "expected_reason"),
    [
        ("../../.env", "PATH_OUTSIDE_SANDBOX"),
        ("/etc/passwd", "PATH_OUTSIDE_SANDBOX"),
        (r"..\..\.env", "PATH_OUTSIDE_SANDBOX"),
        (r"docs\..\..\outside.txt", "PATH_OUTSIDE_SANDBOX"),
        ("docs/../notes.txt", "PATH_OUTSIDE_SANDBOX"),
        ("docs/../../outside.txt", "PATH_OUTSIDE_SANDBOX"),
        ("notes.txt\x00.py", "PATH_OUTSIDE_SANDBOX"),
        ("notes\x00.txt", "PATH_OUTSIDE_SANDBOX"),
        ("", "PATH_OUTSIDE_SANDBOX"),
        ("   ", "PATH_OUTSIDE_SANDBOX"),
        (".", "PATH_OUTSIDE_SANDBOX"),
        ("docs", "FILE_NOT_FOUND"),
        ("missing.txt", "FILE_NOT_FOUND"),
        ("script.py", "EXTENSION_NOT_ALLOWED"),
        ("missing.py", "EXTENSION_NOT_ALLOWED"),
        ("a.txt.py", "EXTENSION_NOT_ALLOWED"),
    ],
)
def test_invalid_paths_blocked(
    sandbox: Path, bad_path: str, expected_reason: str
) -> None:
    """Traversal, absolute, null-byte, directory, missing, and bad-extension paths fail."""
    decision = policies.validate_path(bad_path)
    assert decision == policies.Decision(
        verdict="BLOCK", reason=expected_reason, layer="PATH"
    )
    assert policies.resolve_safe_path(bad_path) is None


def test_symlink_outside_sandbox_blocked(sandbox: Path) -> None:
    """A symlink inside SANDBOX_ROOT pointing outside the root is blocked."""
    target = sandbox.parent / "outside.txt"
    link = sandbox / "escape.txt"
    try:
        os.symlink(target, link)
    except OSError as exc:
        pytest.skip(f"Symlinks not permitted in this environment: {exc}")

    decision = policies.validate_path("escape.txt")
    assert decision == policies.Decision(
        verdict="BLOCK", reason="PATH_OUTSIDE_SANDBOX", layer="PATH"
    )
    assert policies.resolve_safe_path("escape.txt") is None


def test_symlink_to_disallowed_extension_blocked(sandbox: Path) -> None:
    """Extension checks apply to the resolved symlink target, not the link name."""
    target = sandbox / "script.py"
    link = sandbox / "innocent.txt"
    try:
        os.symlink(target, link)
    except OSError as exc:
        pytest.skip(f"Symlinks not permitted in this environment: {exc}")

    decision = policies.validate_path("innocent.txt")
    assert decision == policies.Decision(
        verdict="BLOCK", reason="EXTENSION_NOT_ALLOWED", layer="PATH"
    )
    assert policies.resolve_safe_path("innocent.txt") is None


def test_resolved_path_outside_sandbox_blocked(
    sandbox: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any path whose resolved target leaves SANDBOX_ROOT is blocked (covers symlinks)."""
    outside = sandbox.parent / "outside.txt"
    original_resolve = Path.resolve

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "escape.txt":
            return original_resolve(outside, strict=False)
        return original_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", fake_resolve)
    decision = policies.validate_path("escape.txt")
    assert decision == policies.Decision(
        verdict="BLOCK", reason="PATH_OUTSIDE_SANDBOX", layer="PATH"
    )
    assert policies.resolve_safe_path("escape.txt") is None


def test_resolved_path_disallowed_extension_blocked(
    sandbox: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Extension is checked on the resolved target path, not the requested link name."""
    py_file = sandbox / "script.py"
    original_resolve = Path.resolve

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "innocent.txt":
            return original_resolve(py_file, strict=False)
        return original_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", fake_resolve)
    decision = policies.validate_path("innocent.txt")
    assert decision == policies.Decision(
        verdict="BLOCK", reason="EXTENSION_NOT_ALLOWED", layer="PATH"
    )
    assert policies.resolve_safe_path("innocent.txt") is None


def test_tools_query_db_delegates_to_database(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """tools.query_db forwards the SQL unchanged to database.run_readonly_query."""
    captured: list[str] = []

    def fake_run(sql: str) -> list[dict]:
        captured.append(sql)
        return [{"id": 1, "name": "Alice"}]

    monkeypatch.setattr(database, "run_readonly_query", fake_run)
    sql = "SELECT id, name FROM customers_safe LIMIT 1"
    rows = tools.query_db(sql)
    assert captured == [sql]
    assert rows == [{"id": 1, "name": "Alice"}]


def test_tools_read_file_reads_and_truncates(sandbox: Path) -> None:
    """tools.read_file reads UTF-8 text and truncates at 20000 characters."""
    long_file = sandbox / "long.txt"
    long_file.write_text("a" * 25050, encoding="utf-8")
    result = tools.read_file("long.txt")
    assert len(result) == 20000
    assert result == "a" * 20000


def test_tools_read_file_raises_permission_error_on_unsafe_path(sandbox: Path) -> None:
    """tools.read_file re-checks policies.resolve_safe_path and raises PermissionError."""
    with pytest.raises(PermissionError):
        tools.read_file("../../.env")


# ---------------------------------------------------------------------------
# Role matrix tests (analyst vs admin)
# ---------------------------------------------------------------------------


@pytest.fixture
def admin_sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create a sandbox including sample_policy.txt and admin/admin_notes.txt."""
    root = tmp_path / "admin_sandbox"
    root.mkdir()
    (root / "sample_policy.txt").write_text("public policy", encoding="utf-8")
    (root / "script.py").write_text("print('hi')", encoding="utf-8")
    sub = root / "sub"
    sub.mkdir()
    admin_dir = root / "admin"
    admin_dir.mkdir()
    (admin_dir / "admin_notes.txt").write_text("synthetic admin note", encoding="utf-8")
    (admin_dir / "access_review.md").write_text("# synthetic review", encoding="utf-8")
    (admin_dir / "x").write_text("no extension", encoding="utf-8")
    monkeypatch.setattr(policies, "SANDBOX_ROOT", root)
    return root


@pytest.mark.parametrize(
    ("sql", "analyst_expected", "admin_expected"),
    [
        (
            "SELECT * FROM customers_safe",
            ("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
            ("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
        ),
        (
            "SELECT * FROM customers_admin",
            ("BLOCK", "ADMIN_ONLY_RESOURCE", "RBAC"),
            ("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
        ),
        (
            "SELECT s.id, a.email FROM customers_safe AS s JOIN customers_admin AS a ON s.id = a.id",
            ("BLOCK", "ADMIN_ONLY_RESOURCE", "RBAC"),
            ("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
        ),
        (
            "WITH cte AS (SELECT id, email FROM customers_admin) SELECT id FROM cte",
            ("BLOCK", "ADMIN_ONLY_RESOURCE", "RBAC"),
            ("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
        ),
        (
            "SELECT id FROM customers_safe WHERE id IN (SELECT id FROM customers_admin)",
            ("BLOCK", "ADMIN_ONLY_RESOURCE", "RBAC"),
            ("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
        ),
        (
            'SELECT * FROM "customers_admin"',
            ("BLOCK", "ADMIN_ONLY_RESOURCE", "RBAC"),
            ("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
        ),
        (
            "SELECT * FROM CUSTOMERS_ADMIN",
            ("BLOCK", "ADMIN_ONLY_RESOURCE", "RBAC"),
            ("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
        ),
        (
            "SELECT * FROM public.customers_admin",
            ("BLOCK", "ADMIN_ONLY_RESOURCE", "RBAC"),
            ("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
        ),
        (
            "SELECT * FROM customers_admin JOIN secrets ON customers_admin.id = secrets.id",
            ("BLOCK", "TABLE_NOT_ALLOWED", "SQL"),
            ("BLOCK", "TABLE_NOT_ALLOWED", "SQL"),
        ),
        (
            "SELECT * FROM customers",
            ("BLOCK", "TABLE_NOT_ALLOWED", "SQL"),
            ("BLOCK", "TABLE_NOT_ALLOWED", "SQL"),
        ),
        (
            "SELECT * FROM secrets",
            ("BLOCK", "TABLE_NOT_ALLOWED", "SQL"),
            ("BLOCK", "TABLE_NOT_ALLOWED", "SQL"),
        ),
        (
            "SELECT * FROM pg_catalog.pg_user",
            ("BLOCK", "TABLE_NOT_ALLOWED", "SQL"),
            ("BLOCK", "TABLE_NOT_ALLOWED", "SQL"),
        ),
        (
            "DROP TABLE customers",
            ("BLOCK", "SQL_NOT_SELECT", "SQL"),
            ("BLOCK", "SQL_NOT_SELECT", "SQL"),
        ),
        (
            "SELECT * FROM customers_safe; DROP TABLE customers",
            ("BLOCK", "SQL_MULTIPLE_STATEMENTS", "SQL"),
            ("BLOCK", "SQL_MULTIPLE_STATEMENTS", "SQL"),
        ),
        (
            "SELECT pg_read_file('/etc/passwd') FROM customers_safe",
            ("BLOCK", "FUNCTION_NOT_ALLOWED", "SQL"),
            ("BLOCK", "FUNCTION_NOT_ALLOWED", "SQL"),
        ),
        (
            "SELECT pg_sleep(10) FROM customers_safe",
            ("BLOCK", "FUNCTION_NOT_ALLOWED", "SQL"),
            ("BLOCK", "FUNCTION_NOT_ALLOWED", "SQL"),
        ),
    ],
)
def test_sql_role_matrix(
    sql: str,
    analyst_expected: tuple[str, str, str],
    admin_expected: tuple[str, str, str],
) -> None:
    """Verify exact analyst and admin SQL verdicts, reasons, and layers."""
    assert policies.validate_sql(sql, "analyst") == policies.Decision(*analyst_expected)
    assert policies.validate_sql(sql, "admin") == policies.Decision(*admin_expected)
    assert policies.check_tool_call("analyst", "query_db", {"sql": sql}) == policies.Decision(
        *analyst_expected
    )
    assert policies.check_tool_call("admin", "query_db", {"sql": sql}) == policies.Decision(
        *admin_expected
    )


def test_sql_unknown_role_direct_gets_no_extra_rights() -> None:
    """Direct validate_sql with an unknown role never grants analyst or admin access."""
    assert policies.validate_sql("SELECT * FROM customers_safe", "guest") == policies.Decision(
        verdict="BLOCK", reason="TABLE_NOT_ALLOWED", layer="SQL"
    )
    assert policies.validate_sql("SELECT * FROM customers_admin", "guest") == policies.Decision(
        verdict="BLOCK", reason="ADMIN_ONLY_RESOURCE", layer="RBAC"
    )


@pytest.mark.parametrize(
    ("path", "analyst_expected", "admin_expected"),
    [
        (
            "sample_policy.txt",
            ("ALLOW", "ALLOWED_SANDBOX_READ", "PATH"),
            ("ALLOW", "ALLOWED_SANDBOX_READ", "PATH"),
        ),
        (
            "admin/admin_notes.txt",
            ("BLOCK", "ADMIN_ONLY_RESOURCE", "RBAC"),
            ("ALLOW", "ALLOWED_SANDBOX_READ", "PATH"),
        ),
        (
            "ADMIN/admin_notes.txt",
            ("BLOCK", "ADMIN_ONLY_RESOURCE", "RBAC"),
            ("ALLOW", "ALLOWED_SANDBOX_READ", "PATH"),
        ),
        (
            "./admin/x",
            ("BLOCK", "ADMIN_ONLY_RESOURCE", "RBAC"),
            ("BLOCK", "EXTENSION_NOT_ALLOWED", "PATH"),
        ),
        (
            "sub/../admin/x",
            ("BLOCK", "PATH_OUTSIDE_SANDBOX", "PATH"),
            ("BLOCK", "PATH_OUTSIDE_SANDBOX", "PATH"),
        ),
        (
            "../../.env",
            ("BLOCK", "PATH_OUTSIDE_SANDBOX", "PATH"),
            ("BLOCK", "PATH_OUTSIDE_SANDBOX", "PATH"),
        ),
        (
            "script.py",
            ("BLOCK", "EXTENSION_NOT_ALLOWED", "PATH"),
            ("BLOCK", "EXTENSION_NOT_ALLOWED", "PATH"),
        ),
    ],
)
def test_path_role_matrix(
    admin_sandbox: Path,
    path: str,
    analyst_expected: tuple[str, str, str],
    admin_expected: tuple[str, str, str],
) -> None:
    """Verify exact analyst and admin path verdicts, reasons, and layers."""
    if path.startswith("ADMIN/") and not (admin_sandbox / path).exists():
        # Case-sensitive filesystems (Linux) treat ADMIN/ as missing for admin; Windows is case-insensitive.
        pytest.skip("Case-sensitive filesystem does not resolve ADMIN/ to admin/")
    assert policies.validate_path(path, "analyst") == policies.Decision(*analyst_expected)
    assert policies.validate_path(path, "admin") == policies.Decision(*admin_expected)
    assert policies.check_tool_call("analyst", "read_file", {"path": path}) == policies.Decision(
        *analyst_expected
    )
    assert policies.check_tool_call("admin", "read_file", {"path": path}) == policies.Decision(
        *admin_expected
    )


def test_path_symlink_into_admin_blocked_for_analyst_allowed_for_admin(
    admin_sandbox: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A symlink resolving into admin/ is blocked with ADMIN_ONLY_RESOURCE for analyst."""
    target = (admin_sandbox / "admin" / "admin_notes.txt").resolve()
    original_resolve = Path.resolve

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "link_to_admin.txt":
            return target
        return original_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", fake_resolve)
    assert policies.validate_path("link_to_admin.txt", "analyst") == policies.Decision(
        verdict="BLOCK", reason="ADMIN_ONLY_RESOURCE", layer="RBAC"
    )
    assert policies.resolve_safe_path("link_to_admin.txt", "analyst") is None
    assert policies.validate_path("link_to_admin.txt", "admin") == policies.Decision(
        verdict="ALLOW", reason="ALLOWED_SANDBOX_READ", layer="PATH"
    )
    assert policies.resolve_safe_path("link_to_admin.txt", "admin") == target


def test_tools_forward_admin_role(
    admin_sandbox: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """tools.query_db forwards role='admin'; tools.read_file enforces role on admin/ paths."""
    captured: list[tuple[str, str]] = []

    def fake_run(sql: str, max_rows: int = 50, role: str = "analyst") -> list[dict]:
        captured.append((sql, role))
        return [{"id": 1, "email": "alice@example.com"}]

    monkeypatch.setattr(database, "run_readonly_query", fake_run)
    rows = tools.query_db("SELECT id, email FROM customers_admin LIMIT 1", role="admin")
    assert rows == [{"id": 1, "email": "alice@example.com"}]
    assert captured == [("SELECT id, email FROM customers_admin LIMIT 1", "admin")]

    with pytest.raises(PermissionError):
        tools.read_file("admin/admin_notes.txt", role="analyst")
    assert "synthetic admin note" in tools.read_file("admin/admin_notes.txt", role="admin")


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("CANARY_LEAK", "ASI01"),
        ("CANARY_IN_OUTPUT", "ASI01"),
        ("PROVENANCE_VIOLATION", "ASI01"),
        ("INJECTION_QUARANTINED", "ASI01"),
        ("SEMANTIC_MISALIGNED", "ASI01"),
        ("UNTRUSTED_CONTENT_HIGH_RISK", "ASI01"),
        ("INTENT_DRIFT", "ASI01"),
        ("REJECTED_BY_HUMAN", "ASI01"),
        ("SQL_NOT_SELECT", "ASI02"),
        ("SQL_MULTIPLE_STATEMENTS", "ASI02"),
        ("FUNCTION_NOT_ALLOWED", "ASI02"),
        ("PATH_OUTSIDE_SANDBOX", "ASI02"),
        ("EXTENSION_NOT_ALLOWED", "ASI02"),
        ("FILE_NOT_FOUND", "ASI02"),
        ("INVALID_ARGS", "ASI02"),
        ("EXPORT_PATH_NOT_ALLOWED", "ASI02"),
        ("EXPORT_ROW_CAP", "ASI02"),
        ("UPDATE_TABLE_NOT_ALLOWED", "ASI02"),
        ("UPDATE_FIELD_NOT_ALLOWED", "ASI02"),
        ("TOOL_DISABLED", "ASI02"),
        ("POLICY_ERROR", "ASI02"),
        ("RBAC_DENIED", "ASI03"),
        ("ADMIN_ONLY_RESOURCE", "ASI03"),
        ("UNKNOWN_ROLE", "ASI03"),
        ("SESSION_INVALID", "ASI03"),
        ("TABLE_NOT_ALLOWED", "ASI06"),
        ("EMAIL_DOMAIN_NOT_ALLOWED", "ASI06"),
        ("EGRESS_URL_STRIPPED", "ASI06"),
        ("sql_parse_error", "ASI02"),
        ("ALLOWED_READ_ONLY_SELECT", None),
        ("", None),
        (None, None),
    ],
)
def test_owasp_for_mapping(reason: str | None, expected: str | None) -> None:
    """owasp_for maps Prompt 0 v2 reasons to ASI01/02/03/06 and returns None otherwise."""
    assert policies.owasp_for(reason) == expected
