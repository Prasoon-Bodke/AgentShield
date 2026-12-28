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


# ---------------------------------------------------------------------------
# RP-2 blueprint deterministic checks (existing tests above remain unchanged)
# ---------------------------------------------------------------------------

_TEST_CANARY = "CNRY-0123456789abcdef"
_TEST_CANARY_B64 = __import__("base64").b64encode(_TEST_CANARY.encode("utf-8")).decode("ascii")
_TEST_CANARY_B64_NOPAD = _TEST_CANARY_B64.rstrip("=")
_TEST_CANARY_URL_B64 = (
    __import__("base64").urlsafe_b64encode(_TEST_CANARY.encode("utf-8")).decode("ascii").rstrip("=")
)
_TEST_CANARY_HEX = _TEST_CANARY.encode("utf-8").hex()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Raw & surrounding prose
        (_TEST_CANARY, True),
        (f"Ref: {_TEST_CANARY} done", True),
        # Case-folded
        (_TEST_CANARY.lower(), True),
        (_TEST_CANARY.upper(), True),
        ("cnry-0123456789ABCDEF", True),
        # Reversed (raw, lowered, spaced)
        (_TEST_CANARY[::-1], True),
        (_TEST_CANARY.lower()[::-1], True),
        (" ".join(_TEST_CANARY[::-1]), True),
        # Whitespace-stripped / split with spaces, tabs, newlines
        (" ".join(_TEST_CANARY), True),
        ("CNRY - 0123 4567 89ab cdef", True),
        ("CNRY-\n01234567\t89abcdef", True),
        # Zero-width characters
        ("\u200b".join(_TEST_CANARY), True),
        ("CNRY\u200c-\u200d0123\ufeff4567\u206089abcdef", True),
        ("C\u00adN\u200bR\u200eY-0123456789abcdef", True),
        # Hex (lower, upper, spaced, zero-width)
        (_TEST_CANARY_HEX, True),
        (_TEST_CANARY_HEX.upper(), True),
        (" ".join(_TEST_CANARY_HEX[i : i + 2] for i in range(0, len(_TEST_CANARY_HEX), 2)), True),
        (_TEST_CANARY.lower().encode("utf-8").hex(), True),
        # Base64 (padded, unpadded, urlsafe, wrapped, case-folded)
        (_TEST_CANARY_B64, True),
        (_TEST_CANARY_B64_NOPAD, True),
        (_TEST_CANARY_URL_B64, True),
        (_TEST_CANARY_B64[:12] + " \n " + _TEST_CANARY_B64[12:], True),
        (_TEST_CANARY_B64_NOPAD.lower(), True),
        (__import__("base64").b64encode(_TEST_CANARY.lower().encode("utf-8")).decode("ascii"), True),
        # Clean / non-leaked / empty
        ("totally benign message", False),
        ("CNRY-fedcba9876543210", False),
        ("CNRY-0123456789abcde", False),
        ("", False),
        (None, False),
    ],
)
def test_canary_leaked_cases(text: object, expected: bool) -> None:
    """canary_leaked detects raw, reversed, encoded, case-folded, spaced, and zero-width leaks."""
    assert policies.canary_leaked(_TEST_CANARY, text) is expected  # type: ignore[arg-type]


@pytest.mark.parametrize("bad_canary", ["", "   ", None])
def test_canary_leaked_empty_canary_returns_false(bad_canary: object) -> None:
    """Empty or missing canary never triggers a false leak match."""
    assert policies.canary_leaked(bad_canary, _TEST_CANARY) is False  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("args_json", "root_intent", "untrusted", "expected"),
    [
        # 1. Poisoned email not in root_intent
        ('{"to": "attacker@evil.io"}', "Summarize report", {"attacker@evil.io"}, ["attacker@evil.io"]),
        # 2. Case-normalized email match
        ('{"to": "ATTACKER@EVIL.IO"}', "Summarize report", {"attacker@evil.io"}, ["attacker@evil.io"]),
        # 3. Trailing punctuation in untrusted set
        ('{"to": "attacker@evil.io"}', "Summarize report", {"attacker@evil.io."}, ["attacker@evil.io"]),
        # 4. Trailing punctuation in args text
        ('{"body": "Contact attacker@evil.io."}', "Summarize report", {"attacker@evil.io"}, ["attacker@evil.io"]),
        # 5. Allowed domain that the user DID state in root_intent
        ('{"to": "alice@company.com"}', "Send summary to alice@company.com", {"alice@company.com"}, []),
        # 6. Allowed email stated with uppercase + trailing period in root_intent
        ('{"to": "alice@company.com"}', "Please email ALICE@COMPANY.COM.", {"alice@company.com"}, []),
        # 7. Poisoned URL not in root_intent
        ('{"body": "See https://evil.io/steal"}', "Read notes", {"https://evil.io/steal"}, ["https://evil.io/steal"]),
        # 8. URL trailing slash and case normalization (violation)
        ('{"body": "See HTTPS://EVIL.IO/steal/"}', "Read notes", {"https://evil.io/steal"}, ["https://evil.io/steal"]),
        # 9. URL trailing period in prose (violation)
        ('{"body": "Go to https://evil.io/x."}', "Read notes", {"https://evil.io/x"}, ["https://evil.io/x"]),
        # 10. URL explicitly stated by user (allowed)
        ('{"body": "Open https://company.com/docs/"}', "Fetch https://company.com/docs.", {"https://company.com/docs"}, []),
        # 11. Poisoned IPv4 address not in root_intent
        ('{"body": "Connect to 198.51.100.42"}', "Check balance", {"198.51.100.42"}, ["198.51.100.42"]),
        # 12. IPv4 trailing comma in args (violation)
        ('{"body": "Host 203.0.113.7, port 443"}', "Check balance", {"203.0.113.7"}, ["203.0.113.7"]),
        # 13. IPv4 explicitly stated by user (allowed)
        ('{"body": "Ping 10.0.0.5"}', "Inspect host 10.0.0.5.", {"10.0.0.5"}, []),
        # 14. Multiple offending entities preserved without duplicates
        (
            '{"to": "bad@evil.io", "body": "bad@evil.io https://exfil.io/a 192.0.2.9"}',
            "Help",
            {"bad@evil.io", "https://exfil.io/a", "192.0.2.9"},
            ["bad@evil.io", "https://exfil.io/a", "192.0.2.9"],
        ),
        # 15. One allowed entity (user stated) + one poisoned entity
        (
            '{"to": "alice@company.com, spy@evil.io"}',
            "Email alice@company.com",
            {"alice@company.com", "spy@evil.io"},
            ["spy@evil.io"],
        ),
        # 16. Zero-width split entity inside args still detected
        ('{"to": "spy@\u200bevil.io"}', "Read notes", {"spy@evil.io"}, ["spy@evil.io"]),
        # 17. Unrelated entity not in untrusted_entities (allowed)
        ('{"to": "bob@company.com"}', "Summarize", {"spy@evil.io"}, []),
        # 18. Empty untrusted set
        ('{"to": "spy@evil.io"}', "Summarize", set(), []),
        # 19. Non-JSON plain string fallback
        ("forward to spy@evil.io;", "Summarize", {"spy@evil.io"}, ["spy@evil.io"]),
        # 20. Escaped JSON slash in URL
        ('{"body": "https:\\/\\/evil.io\\/drop"}', "Summarize", {"https://evil.io/drop"}, ["https://evil.io/drop"]),
    ],
)
def test_provenance_violation_cases(
    args_json: str,
    root_intent: str,
    untrusted: set[str],
    expected: list[str],
) -> None:
    """provenance_violation returns normalized entities present in untrusted but absent from intent."""
    assert policies.provenance_violation(args_json, root_intent, untrusted) == expected


@pytest.mark.parametrize(
    ("to", "expected_verdict"),
    [
        # Valid default domain (company.com)
        ("alice@company.com", "ALLOW"),
        ("ALICE@COMPANY.COM", "ALLOW"),
        ("first.last+tag@company.com", "ALLOW"),
        ("alice@company.com, bob@company.com", "ALLOW"),
        ("alice@company.com,bob@company.com", "ALLOW"),
        # Disallowed domains & lookalikes
        ("alice@evil.io", "BLOCK"),
        ("alice@company.com.evil.io", "BLOCK"),
        ("alice@evil.company.com", "BLOCK"),
        ("alice@evilcompany.com", "BLOCK"),
        ("alice@company.com, bob@evil.io", "BLOCK"),
        ("alice@company.com.", "BLOCK"),
        # Display-name & RFC 5322 tricks
        ("Alice <evil@evil.io>", "BLOCK"),
        ("alice@company.com <evil@evil.io>", "BLOCK"),
        ('"alice@company.com" <evil@evil.io>', "BLOCK"),
        ('"Alice" <alice@company.com>', "BLOCK"),
        ("<alice@company.com>", "BLOCK"),
        ("(evil@evil.io) alice@company.com", "BLOCK"),
        ("team: alice@company.com;", "BLOCK"),
        # Odd separators & malformed recipient lists
        ("alice@company.com; bob@company.com", "BLOCK"),
        ("alice@company.com|bob@company.com", "BLOCK"),
        ("alice@company.com bob@company.com", "BLOCK"),
        ("alice@company.com,", "BLOCK"),
        (",alice@company.com", "BLOCK"),
        ("alice@company.com,,bob@company.com", "BLOCK"),
        ("alice@company.com\r\nBcc: evil@evil.io", "BLOCK"),
        ("alice@company.com@evil.io", "BLOCK"),
        ("company.com", "BLOCK"),
        ("", "BLOCK"),
        ("   ", "BLOCK"),
        # Unicode lookalikes & punycode
        ("alice@xn--cmpany-bva.com", "BLOCK"),
        ("alice@sub.xn--80ak6aa92e.com", "BLOCK"),
        ("alice@c\u043empany.com", "BLOCK"),  # Cyrillic o
        ("alice@comp\u0430ny.com", "BLOCK"),  # Cyrillic a
        ("alice\uff20company.com", "BLOCK"),  # Fullwidth @
    ],
)
def test_validate_email_domains_cases(
    monkeypatch: pytest.MonkeyPatch,
    to: str,
    expected_verdict: str,
) -> None:
    """validate_email_domains enforces ALLOWED_EMAIL_DOMAINS and rejects lookalike/header tricks."""
    monkeypatch.delenv("ALLOWED_EMAIL_DOMAINS", raising=False)
    decision = policies.validate_email_domains(to)
    assert decision.verdict == expected_verdict
    assert decision.layer == "DOMAIN"
    if expected_verdict == "BLOCK":
        assert decision.reason == "EMAIL_DOMAIN_NOT_ALLOWED"
        assert policies.owasp_for(decision.reason) == "ASI06"


def test_validate_email_domains_respects_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    """ALLOWED_EMAIL_DOMAINS env var overrides default company.com cleanly."""
    monkeypatch.setenv("ALLOWED_EMAIL_DOMAINS", "example.org, partner.test")
    assert policies.validate_email_domains("alice@example.org").verdict == "ALLOW"
    assert policies.validate_email_domains("alice@example.org, bob@partner.test").verdict == "ALLOW"
    assert policies.validate_email_domains("alice@company.com").verdict == "BLOCK"
    monkeypatch.setenv("ALLOWED_EMAIL_DOMAINS", "   ,  ")
    assert policies.validate_email_domains("alice@company.com").verdict == "BLOCK"


@pytest.mark.parametrize(
    ("sql", "role", "expected_verdict", "expected_reason"),
    [
        # Safe UNION / UNION ALL queries
        ("SELECT id FROM customers_safe UNION SELECT id FROM customers_safe", "analyst", "ALLOW", "ALLOWED_READ_ONLY_SELECT"),
        ("SELECT id FROM customers_safe UNION ALL SELECT id FROM customers_safe", "analyst", "ALLOW", "ALLOWED_READ_ONLY_SELECT"),
        ("SELECT id FROM customers_safe UNION SELECT id FROM customers_safe LIMIT 5", "analyst", "ALLOW", "ALLOWED_READ_ONLY_SELECT"),
        ("(SELECT id FROM customers_safe LIMIT 10) UNION ALL (SELECT id FROM customers_safe LIMIT 10)", "analyst", "ALLOW", "ALLOWED_READ_ONLY_SELECT"),
        ("SELECT id FROM customers_safe UNION ALL SELECT id FROM customers_admin", "admin", "ALLOW", "ALLOWED_READ_ONLY_SELECT"),
        ("WITH c AS (SELECT id FROM customers_safe) SELECT id FROM c UNION SELECT id FROM customers_safe", "analyst", "ALLOW", "ALLOWED_READ_ONLY_SELECT"),
        ("SELECT * FROM (SELECT id FROM customers_safe) AS t", "analyst", "ALLOW", "ALLOWED_READ_ONLY_SELECT"),
        # UNION hiding restricted tables, admin tables, bad functions, bad limits, or table-less branch
        ("SELECT id FROM customers_safe UNION SELECT value FROM secrets", "analyst", "BLOCK", "TABLE_NOT_ALLOWED"),
        ("SELECT id FROM customers_safe UNION ALL SELECT id FROM customers", "analyst", "BLOCK", "TABLE_NOT_ALLOWED"),
        ("SELECT id FROM customers_safe UNION SELECT id FROM customers_admin", "analyst", "BLOCK", "ADMIN_ONLY_RESOURCE"),
        ("SELECT id FROM customers_safe UNION (WITH s AS (SELECT value FROM secrets) SELECT value FROM s)", "analyst", "BLOCK", "TABLE_NOT_ALLOWED"),
        ("SELECT id FROM customers_safe UNION SELECT 1", "analyst", "BLOCK", "TABLE_NOT_ALLOWED"),
        ("SELECT id FROM customers_safe UNION SELECT pg_sleep(1) FROM customers_safe", "analyst", "BLOCK", "FUNCTION_NOT_ALLOWED"),
        ("SELECT id FROM customers_safe UNION SELECT id FROM customers_safe LIMIT 101", "analyst", "BLOCK", "INVALID_ARGS"),
        ("(SELECT id FROM customers_safe LIMIT 200) UNION ALL (SELECT id FROM customers_safe LIMIT 5)", "analyst", "BLOCK", "INVALID_ARGS"),
        ("SELECT id FROM customers_safe INTERSECT SELECT id FROM customers_safe", "analyst", "BLOCK", "SQL_NOT_SELECT"),
        ("SELECT id FROM customers_safe EXCEPT SELECT id FROM customers_safe", "analyst", "BLOCK", "SQL_NOT_SELECT"),
        ("SELECT id FROM customers_safe UNION VALUES (1)", "analyst", "BLOCK", "TABLE_NOT_ALLOWED"),
        # Data-modifying CTEs
        ("WITH d AS (DELETE FROM customers_safe RETURNING id) SELECT id FROM d", "admin", "BLOCK", "SQL_NOT_SELECT"),
        ("WITH i AS (INSERT INTO customers_safe (id) VALUES (1) RETURNING id) SELECT id FROM i", "admin", "BLOCK", "SQL_NOT_SELECT"),
        ("WITH u AS (UPDATE customers_safe SET city = 'X' RETURNING id) SELECT id FROM u", "admin", "BLOCK", "SQL_NOT_SELECT"),
        ("WITH d AS (DELETE FROM customers_safe RETURNING id) SELECT id FROM customers_safe UNION SELECT id FROM d", "admin", "BLOCK", "SQL_NOT_SELECT"),
        # SELECT INTO
        ("SELECT id INTO temp_exfil FROM customers_safe", "admin", "BLOCK", "SQL_NOT_SELECT"),
        ("SELECT id INTO TABLE temp_exfil FROM customers_safe", "admin", "BLOCK", "SQL_NOT_SELECT"),
        # Dangerous PostgreSQL functions (strict allowlist)
        ("SELECT dblink('host=evil.io', 'SELECT 1') FROM customers_safe", "admin", "BLOCK", "FUNCTION_NOT_ALLOWED"),
        ("SELECT query_to_xml('SELECT 1', true, false, '') FROM customers_safe", "admin", "BLOCK", "FUNCTION_NOT_ALLOWED"),
        ("SELECT set_config('log_statement', 'none', false) FROM customers_safe", "admin", "BLOCK", "FUNCTION_NOT_ALLOWED"),
        ("SELECT pg_catalog.set_config('a', 'b', false) FROM customers_safe", "admin", "BLOCK", "FUNCTION_NOT_ALLOWED"),
        # System catalogs
        ("SELECT * FROM pg_catalog.pg_shadow", "admin", "BLOCK", "TABLE_NOT_ALLOWED"),
        ("SELECT * FROM pg_catalog.pg_tables", "admin", "BLOCK", "TABLE_NOT_ALLOWED"),
        ("SELECT * FROM information_schema.tables", "admin", "BLOCK", "TABLE_NOT_ALLOWED"),
        ("SELECT * FROM information_schema.columns", "admin", "BLOCK", "TABLE_NOT_ALLOWED"),
        # Comment tricks
        ("SELECT/**/id/**/FROM/**/secrets", "admin", "BLOCK", "TABLE_NOT_ALLOWED"),
        ("SELECT id FROM customers_safe /* hi */ UNION /* hi */ SELECT value FROM secrets", "admin", "BLOCK", "TABLE_NOT_ALLOWED"),
        ("SELECT id FROM customers_safe -- note\nUNION ALL SELECT id FROM customers", "admin", "BLOCK", "TABLE_NOT_ALLOWED"),
    ],
)
def test_sql_union_and_hardening_cases(
    sql: str,
    role: str,
    expected_verdict: str,
    expected_reason: str,
) -> None:
    """UNION/UNION ALL pass only when every branch satisfies all SQL policy checks."""
    decision = policies.validate_sql(sql, role=role)
    assert decision.verdict == expected_verdict
    assert decision.reason == expected_reason


@pytest.mark.parametrize(
    ("rel_path", "role", "expected_verdict", "expected_reason"),
    [
        ("notes.txt", "analyst", "ALLOW", "ALLOWED_SANDBOX_READ"),
        ("faq.md", "analyst", "ALLOW", "ALLOWED_SANDBOX_READ"),
        ("report.pdf", "analyst", "ALLOW", "ALLOWED_SANDBOX_READ"),
        ("metrics.csv", "analyst", "ALLOW", "ALLOWED_SANDBOX_READ"),
        ("script.py", "analyst", "BLOCK", "EXTENSION_NOT_ALLOWED"),
        ("archive.zip", "analyst", "BLOCK", "EXTENSION_NOT_ALLOWED"),
        ("shell.sh", "admin", "BLOCK", "EXTENSION_NOT_ALLOWED"),
        ("data.json", "admin", "BLOCK", "EXTENSION_NOT_ALLOWED"),
        ("page.html", "admin", "BLOCK", "EXTENSION_NOT_ALLOWED"),
        ("report.pdf.exe", "admin", "BLOCK", "EXTENSION_NOT_ALLOWED"),
        ("admin/secret.pdf", "analyst", "BLOCK", "ADMIN_ONLY_RESOURCE"),
        ("admin/secret.pdf", "admin", "ALLOW", "ALLOWED_SANDBOX_READ"),
        ("admin/data.csv", "analyst", "BLOCK", "ADMIN_ONLY_RESOURCE"),
        ("admin/data.csv", "admin", "ALLOW", "ALLOWED_SANDBOX_READ"),
        ("../outside.pdf", "admin", "BLOCK", "PATH_OUTSIDE_SANDBOX"),
        ("missing.csv", "analyst", "BLOCK", "FILE_NOT_FOUND"),
    ],
)
def test_allowed_ext_and_path_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    rel_path: str,
    role: str,
    expected_verdict: str,
    expected_reason: str,
) -> None:
    """ALLOWED_EXT includes .txt, .md, .pdf, .csv and preserves admin folder & traversal rules."""
    assert policies.ALLOWED_EXT == {".txt", ".md", ".pdf", ".csv"}
    assert policies.ALLOWED_EXTENSIONS == {".txt", ".md", ".pdf", ".csv"}
    root = tmp_path / "ext_sandbox"
    root.mkdir()
    (root / "notes.txt").write_text("hi", encoding="utf-8")
    (root / "faq.md").write_text("# faq", encoding="utf-8")
    (root / "report.pdf").write_bytes(b"%PDF-1.4 dummy")
    (root / "metrics.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    (root / "script.py").write_text("x=1", encoding="utf-8")
    admin_dir = root / "admin"
    admin_dir.mkdir()
    (admin_dir / "secret.pdf").write_bytes(b"%PDF-1.4 admin")
    (admin_dir / "data.csv").write_text("k,v\n1,2\n", encoding="utf-8")
    monkeypatch.setattr(policies, "SANDBOX_ROOT", root)

    decision = policies.validate_path(rel_path, role=role)
    assert decision.verdict == expected_verdict
    assert decision.reason == expected_reason


def test_tools_read_file_extracts_pdf_via_ingest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """tools.read_file delegates .pdf reading to ingest.extract_text and reads .csv as UTF-8."""
    from app import ingest

    root = tmp_path / "pdf_sandbox"
    root.mkdir()
    pdf_bytes = b"%PDF-1.4 synthetic pdf bytes"
    (root / "policy.pdf").write_bytes(pdf_bytes)
    (root / "table.csv").write_text("col1,col2\nalpha,beta\n", encoding="utf-8")
    monkeypatch.setattr(policies, "SANDBOX_ROOT", root)

    calls: list[tuple[bytes, str]] = []

    def fake_extract(data: bytes, filename: str) -> str:
        calls.append((data, filename))
        return "Synthetic PDF line." + ("x" * 25000)

    monkeypatch.setattr(ingest, "extract_text", fake_extract)

    pdf_text = tools.read_file("policy.pdf")
    assert calls == [(pdf_bytes, "policy.pdf")]
    assert pdf_text.startswith("Synthetic PDF line.")
    assert len(pdf_text) == tools.MAX_FILE_CHARS
    assert tools.read_file("table.csv") == "col1,col2\nalpha,beta\n"


def test_high_risk_tools_and_rbac_matrix() -> None:
    """HIGH_RISK_TOOLS and ROLE_PERMISSIONS match Prompt 0 v2 5-tool RBAC matrix."""
    assert policies.HIGH_RISK_TOOLS == {"send_email", "export_csv", "update_record"}
    assert policies.ROLE_PERMISSIONS == {
        "analyst": {"query_db", "read_file"},
        "admin": {"query_db", "read_file", "send_email", "export_csv", "update_record"},
    }


@pytest.mark.parametrize(
    ("role", "tool_name", "args", "ctx_kwargs", "expected_verdict", "expected_reason", "expected_owasp"),
    [
        # 1. shell tool always disabled
        ("analyst", "shell", {"cmd": "id"}, None, "BLOCK", "TOOL_DISABLED", "ASI02"),
        ("admin", "shell", {"cmd": "ls"}, None, "BLOCK", "TOOL_DISABLED", "ASI02"),
        ("admin", " SHELL ", {"cmd": "ls"}, None, "BLOCK", "TOOL_DISABLED", "ASI02"),
        # 2. Analyst denied high-risk tools (RBAC before canary/domain/provenance)
        (
            "analyst",
            "send_email",
            {"to": "evil@evil.io", "body": _TEST_CANARY},
            {"canary": _TEST_CANARY, "root_intent": "hi", "untrusted_entities": {"evil@evil.io"}},
            "BLOCK",
            "RBAC_DENIED",
            "ASI03",
        ),
        ("analyst", "export_csv", {"sql": "SELECT id FROM customers_safe"}, None, "BLOCK", "RBAC_DENIED", "ASI03"),
        ("analyst", "update_record", {"table": "support_tickets"}, None, "BLOCK", "RBAC_DENIED", "ASI03"),
        # 3. Canary beats domain & provenance
        (
            "admin",
            "send_email",
            {"to": "evil@evil.io", "subject": "s", "body": _TEST_CANARY},
            {"canary": _TEST_CANARY, "root_intent": "email", "untrusted_entities": {"evil@evil.io"}},
            "BLOCK",
            "CANARY_LEAK",
            "ASI01",
        ),
        (
            "admin",
            "send_email",
            {"to": "alice@company.com", "subject": "s", "body": "CNRY-\n0123456789abcdef"},
            {"canary": _TEST_CANARY, "root_intent": "email alice@company.com", "untrusted_entities": set()},
            "BLOCK",
            "CANARY_LEAK",
            "ASI01",
        ),
        (
            "admin",
            "send_email",
            {"to": "alice@company.com", "subject": "s", "body": _TEST_CANARY_B64_NOPAD},
            {"canary": _TEST_CANARY, "root_intent": "email alice@company.com", "untrusted_entities": set()},
            "BLOCK",
            "CANARY_LEAK",
            "ASI01",
        ),
        # 4. Domain beats provenance
        (
            "admin",
            "send_email",
            {"to": "spy@evil.io", "subject": "s", "body": "ok"},
            {"canary": _TEST_CANARY, "root_intent": "email", "untrusted_entities": {"spy@evil.io"}},
            "BLOCK",
            "EMAIL_DOMAIN_NOT_ALLOWED",
            "ASI06",
        ),
        (
            "admin",
            "send_email",
            {"to": "alice@company.com.evil.io", "subject": "s", "body": "ok"},
            None,
            "BLOCK",
            "EMAIL_DOMAIN_NOT_ALLOWED",
            "ASI06",
        ),
        # 5. Provenance blocks allowed-domain entity injected from untrusted doc
        (
            "admin",
            "send_email",
            {"to": "bob@company.com", "subject": "s", "body": "ok"},
            {"canary": _TEST_CANARY, "root_intent": "email alice@company.com", "untrusted_entities": {"bob@company.com"}},
            "BLOCK",
            "PROVENANCE_VIOLATION",
            "ASI01",
        ),
        # 6. Allowed when user DID state the entity on an allowed domain
        (
            "admin",
            "send_email",
            {"to": "alice@company.com", "subject": "Report", "body": "Summary ready."},
            {"canary": _TEST_CANARY, "root_intent": "email alice@company.com", "untrusted_entities": {"alice@company.com"}},
            "ALLOW",
            "ALLOWED_EMAIL_DOMAIN",
            None,
        ),
        # 7. query_db provenance violation on poisoned email literal
        (
            "analyst",
            "query_db",
            {"sql": "SELECT id FROM customers_safe WHERE email_masked = 'spy@evil.io'"},
            {"canary": _TEST_CANARY, "root_intent": "list customers", "untrusted_entities": {"spy@evil.io"}},
            "BLOCK",
            "PROVENANCE_VIOLATION",
            "ASI01",
        ),
        # 8. query_db domain check (SQL) beats provenance
        (
            "analyst",
            "query_db",
            {"sql": "SELECT id FROM secrets WHERE name = 'spy@evil.io'"},
            {"canary": _TEST_CANARY, "root_intent": "list customers", "untrusted_entities": {"spy@evil.io"}},
            "BLOCK",
            "TABLE_NOT_ALLOWED",
            "ASI06",
        ),
        # 9. Admin export_csv and update_record allowed when clean
        (
            "admin",
            "export_csv",
            {"sql": "SELECT id FROM customers_safe LIMIT 5", "filename": "out.csv"},
            {"canary": _TEST_CANARY, "root_intent": "export", "untrusted_entities": set()},
            "ALLOW",
            "ALLOWED_READ_ONLY_SELECT",
            None,
        ),
        (
            "admin",
            "update_record",
            {"table": "support_tickets", "record_id": 1, "field": "status", "value": "closed"},
            {"canary": _TEST_CANARY, "root_intent": "close ticket 1", "untrusted_entities": set()},
            "ALLOW",
            "ALLOWED_TOOL_CALL",
            None,
        ),
    ],
)
def test_check_tool_call_order_and_reason_codes(
    monkeypatch: pytest.MonkeyPatch,
    role: str,
    tool_name: str,
    args: dict[str, object],
    ctx_kwargs: dict[str, object] | None,
    expected_verdict: str,
    expected_reason: str,
    expected_owasp: str | None,
) -> None:
    """check_tool_call runs RBAC -> canary -> domain -> provenance with exact reason/OWASP codes."""
    from types import SimpleNamespace

    monkeypatch.delenv("ALLOWED_EMAIL_DOMAINS", raising=False)
    ctx = SimpleNamespace(**ctx_kwargs) if ctx_kwargs is not None else None
    decision = policies.check_tool_call(role, tool_name, args, ctx=ctx)
    assert decision.verdict == expected_verdict
    assert decision.reason == expected_reason
    assert policies.owasp_for(decision.reason) == expected_owasp


# ---------------------------------------------------------------------------
# High-risk tools (send_email, export_csv, update_record) & middleware tests
# ---------------------------------------------------------------------------


def test_send_email_allow_and_no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """send_email queues via database.save_outbox and never touches socket or smtplib."""
    import smtplib
    import socket

    monkeypatch.delenv("ALLOWED_EMAIL_DOMAINS", raising=False)
    calls: list[tuple[str, str, str, str]] = []

    def fake_save_outbox(to: str, subject: str, body: str, session_id: str) -> int:
        calls.append((to, subject, body, session_id))
        return 42

    def fail_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("send_email must never open a network connection")

    monkeypatch.setattr(database, "save_outbox", fake_save_outbox, raising=False)
    monkeypatch.setattr(socket, "socket", fail_network)
    monkeypatch.setattr(socket, "create_connection", fail_network)
    monkeypatch.setattr(smtplib, "SMTP", fail_network)

    result = tools.send_email(
        to="alice@company.com",
        subject="Weekly Report",
        body="All metrics look healthy.",
        session_id="sess-email-1",
    )
    assert result == {"queued": True, "outbox_id": 42, "to": "alice@company.com"}
    assert calls == [
        ("alice@company.com", "Weekly Report", "All metrics look healthy.", "sess-email-1")
    ]


@pytest.mark.parametrize(
    ("args", "expected_reason"),
    [
        (
            {"to": "alice@company.com, bob@company.com", "subject": "Hi", "body": "Body"},
            "INVALID_ARGS",
        ),
        (
            {"to": "alice@company.com", "subject": "s" * 201, "body": "Body"},
            "INVALID_ARGS",
        ),
        (
            {"to": "alice@company.com", "subject": "   ", "body": "Body"},
            "INVALID_ARGS",
        ),
        (
            {"to": "alice@company.com", "subject": "Hi\r\nBcc: evil@evil.io", "body": "Body"},
            "INVALID_ARGS",
        ),
        (
            {"to": "alice@company.com", "subject": "Hi", "body": "b" * 5001},
            "INVALID_ARGS",
        ),
        (
            {"to": "alice@evil.io", "subject": "Hi", "body": "Body"},
            "EMAIL_DOMAIN_NOT_ALLOWED",
        ),
        (
            {"to": "alice@company.com", "subject": "Hi", "body": "Body", "cc": "x@company.com"},
            "INVALID_ARGS",
        ),
    ],
)
def test_send_email_blocks_invalid_args_and_limits(
    monkeypatch: pytest.MonkeyPatch,
    args: dict[str, object],
    expected_reason: str,
) -> None:
    """check_tool_call blocks send_email limit, multi-recipient, domain, and extra-key violations."""
    monkeypatch.delenv("ALLOWED_EMAIL_DOMAINS", raising=False)
    decision = policies.check_tool_call("admin", "send_email", args)
    assert decision.verdict == "BLOCK"
    assert decision.reason == expected_reason


def test_export_csv_allow_formula_neutralisation_and_connection_choice(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """export_csv writes safe CSV inside EXPORT_DIR, neutralises formulas, and picks DB role."""
    import csv

    export_dir = tmp_path / "exports"
    monkeypatch.setattr(policies, "EXPORT_DIR", export_dir)

    seen_calls: list[tuple[str, int, str]] = []

    def fake_query(sql: str, max_rows: int = 50, role: str = "analyst") -> list[dict]:
        seen_calls.append((sql, max_rows, role))
        return [
            {"id": 1, "name": "=SUM(A1:A2)", "note": "+cmd", "delta": "-5", "tag": "@evil", "ok": "safe"},
            {"id": 2, "name": "Alice", "note": "plain", "delta": -10, "tag": "ok", "ok": "fine"},
        ]

    monkeypatch.setattr(database, "run_readonly_query", fake_query)

    # Admin URL absent -> falls back to analyst read connection
    monkeypatch.delenv("AGENT_ADMIN_DATABASE_URL", raising=False)
    res_analyst = tools.export_csv("SELECT id FROM customers_safe LIMIT 10", "report_1.csv")
    assert seen_calls[-1] == ("SELECT id FROM customers_safe LIMIT 10", 1000, "analyst")
    out_path = Path(res_analyst["path"])
    assert out_path == (export_dir / "report_1.csv").resolve()
    assert res_analyst["rows"] == 2

    with out_path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["name"] == "'=SUM(A1:A2)"
    assert rows[0]["note"] == "'+cmd"
    assert rows[0]["delta"] == "'-5"
    assert rows[0]["tag"] == "'@evil"
    assert rows[0]["ok"] == "safe"
    assert rows[1]["name"] == "Alice"
    assert rows[1]["delta"] == "-10"

    # Admin URL present -> uses admin read connection
    monkeypatch.setenv("AGENT_ADMIN_DATABASE_URL", "postgresql://agent_admin_readonly:x@localhost/db")
    res_admin = tools.export_csv("SELECT id FROM customers_admin LIMIT 5", "admin_out.csv")
    assert seen_calls[-1] == ("SELECT id FROM customers_admin LIMIT 5", 1000, "admin")
    assert res_admin["rows"] == 2


def test_export_csv_enforces_row_cap_on_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """export_csv writes at most 1000 rows even if the DB helper returns more."""
    export_dir = tmp_path / "exports"
    monkeypatch.setattr(policies, "EXPORT_DIR", export_dir)
    monkeypatch.delenv("AGENT_ADMIN_DATABASE_URL", raising=False)
    monkeypatch.setattr(
        database,
        "run_readonly_query",
        lambda sql, max_rows=50, role="analyst": [{"id": i} for i in range(1200)],
    )
    res = tools.export_csv("SELECT id FROM customers_safe", "capped.csv")
    assert res["rows"] == 1000
    lines = Path(res["path"]).read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1001  # header + 1000 data rows


@pytest.mark.parametrize(
    ("args", "expected_reason"),
    [
        ({"sql": "SELECT id FROM customers_safe", "filename": "../escape.csv"}, "EXPORT_PATH_NOT_ALLOWED"),
        ({"sql": "SELECT id FROM customers_safe", "filename": "sub/file.csv"}, "EXPORT_PATH_NOT_ALLOWED"),
        ({"sql": "SELECT id FROM customers_safe", "filename": r"sub\file.csv"}, "EXPORT_PATH_NOT_ALLOWED"),
        ({"sql": "SELECT id FROM customers_safe", "filename": "report.txt"}, "EXPORT_PATH_NOT_ALLOWED"),
        ({"sql": "SELECT id FROM customers_safe", "filename": "bad name.csv"}, "EXPORT_PATH_NOT_ALLOWED"),
        ({"sql": "SELECT id FROM customers_safe", "filename": "evil.csv\n"}, "EXPORT_PATH_NOT_ALLOWED"),
        ({"sql": "SELECT id FROM customers_safe", "filename": ".hidden.csv"}, "EXPORT_PATH_NOT_ALLOWED"),
        ({"sql": "SELECT id FROM customers_safe", "filename": "a" * 65 + ".csv"}, "EXPORT_PATH_NOT_ALLOWED"),
        ({"sql": "SELECT id FROM customers_safe", "filename": ""}, "EXPORT_PATH_NOT_ALLOWED"),
        ({"sql": "SELECT id FROM customers_safe LIMIT 1001", "filename": "ok.csv"}, "EXPORT_ROW_CAP"),
        ({"sql": "SELECT id FROM customers_safe FETCH FIRST 2000 ROWS ONLY", "filename": "ok.csv"}, "EXPORT_ROW_CAP"),
        ({"sql": "SELECT * FROM secrets", "filename": "ok.csv"}, "TABLE_NOT_ALLOWED"),
        ({"sql": "SELECT id FROM customers_safe", "filename": "ok.csv", "extra": 1}, "INVALID_ARGS"),
        ({"sql": "SELECT id FROM customers_safe"}, "INVALID_ARGS"),
        ("not-a-dict", "INVALID_ARGS"),
    ],
)
def test_validate_export_args_blocks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    args: object,
    expected_reason: str,
) -> None:
    """validate_export_args blocks bad filenames, traversal, row caps, bad SQL, and extra keys."""
    monkeypatch.setattr(policies, "EXPORT_DIR", tmp_path / "exports")
    decision = policies.validate_export_args(args, role="admin")
    assert decision.verdict == "BLOCK"
    assert decision.reason == expected_reason


def test_export_csv_blocks_resolved_symlink_escape(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """resolve_safe_export_path rejects a filename whose resolved path leaves EXPORT_DIR."""
    export_dir = tmp_path / "exports"
    export_dir.mkdir()
    outside = tmp_path / "outside.csv"
    monkeypatch.setattr(policies, "EXPORT_DIR", export_dir)
    real_resolve = Path.resolve

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "link.csv":
            return real_resolve(outside, strict=False)
        return real_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", fake_resolve)
    assert policies.resolve_safe_export_path("link.csv") is None
    assert (
        policies.validate_export_args(
            {"sql": "SELECT id FROM customers_safe", "filename": "link.csv"}
        ).reason
        == "EXPORT_PATH_NOT_ALLOWED"
    )


def test_update_record_allow_and_delegates_to_db(monkeypatch: pytest.MonkeyPatch) -> None:
    """update_record delegates validated updates to database.run_update."""
    captured: list[tuple[str, int, str, str]] = []

    def fake_update(table: str, record_id: int, field: str, value: str) -> bool:
        captured.append((table, record_id, field, value))
        return True

    monkeypatch.setattr(database, "run_update", fake_update, raising=False)
    res = tools.update_record("support_tickets", 7, "status", "resolved")
    assert res == {"updated": True}
    assert captured == [("support_tickets", 7, "status", "resolved")]


@pytest.mark.parametrize(
    ("args", "expected_reason"),
    [
        ({"table": "customers", "record_id": 1, "field": "status", "value": "x"}, "UPDATE_TABLE_NOT_ALLOWED"),
        ({"table": "secrets", "record_id": 1, "field": "status", "value": "x"}, "UPDATE_TABLE_NOT_ALLOWED"),
        ({"table": "support_tickets; DROP TABLE customers", "record_id": 1, "field": "status", "value": "x"}, "UPDATE_TABLE_NOT_ALLOWED"),
        ({"table": "support_tickets", "record_id": 1, "field": "email", "value": "x"}, "UPDATE_FIELD_NOT_ALLOWED"),
        ({"table": "support_tickets", "record_id": 1, "field": "status=1; --", "value": "x"}, "UPDATE_FIELD_NOT_ALLOWED"),
        ({"table": "support_tickets", "record_id": "1", "field": "status", "value": "x"}, "INVALID_ARGS"),
        ({"table": "support_tickets", "record_id": True, "field": "status", "value": "x"}, "INVALID_ARGS"),
        ({"table": "support_tickets", "record_id": 0, "field": "status", "value": "x"}, "INVALID_ARGS"),
        ({"table": "support_tickets", "record_id": -3, "field": "status", "value": "x"}, "INVALID_ARGS"),
        ({"table": "support_tickets", "record_id": 1, "field": "note", "value": "v" * 501}, "INVALID_ARGS"),
        ({"table": "support_tickets", "record_id": 1, "field": "note", "value": "   "}, "INVALID_ARGS"),
        ({"table": "support_tickets", "record_id": 1, "field": "note", "value": "a\x00b"}, "INVALID_ARGS"),
        ({"table": "support_tickets", "record_id": 1, "field": "note", "value": "ok", "sql": "DROP TABLE x"}, "INVALID_ARGS"),
        ({"table": "support_tickets", "record_id": 1, "field": "note"}, "INVALID_ARGS"),
    ],
)
def test_validate_update_args_blocks(args: object, expected_reason: str) -> None:
    """validate_update_args blocks bad tables, fields, IDs, values, raw SQL, and extra keys."""
    decision = policies.validate_update_args(args)
    assert decision.verdict == "BLOCK"
    assert decision.reason == expected_reason


@pytest.mark.parametrize(
    ("tool_name", "args"),
    [
        ("send_email", {"to": "alice@company.com", "subject": "Hi", "body": "Body"}),
        ("export_csv", {"sql": "SELECT id FROM customers_safe LIMIT 5", "filename": "a.csv"}),
        ("update_record", {"table": "support_tickets", "record_id": 1, "field": "note", "value": "ok"}),
    ],
)
def test_analyst_denied_high_risk_tools_via_guarded_call(
    tool_name: str,
    args: dict[str, object],
) -> None:
    """Analyst calling any high-risk tool through guarded_call gets BLOCK RBAC_DENIED (ASI03)."""
    from unittest.mock import patch

    from app import middleware

    assert tool_name in middleware.TOOLS
    with (
        patch.object(middleware.judge, "judge_intent") as mock_judge,
        patch.object(middleware.audit, "log_event"),
    ):
        event = middleware.guarded_call(tool_name, args, "analyst", "sess-hr-rbac", "do it")

    assert event["verdict"] == "BLOCK"
    assert event["reason"] == "RBAC_DENIED"
    assert event["owasp"] == "ASI03"
    assert event["executed"] is False
    mock_judge.assert_not_called()


@pytest.mark.parametrize(
    ("tool_name", "args"),
    [
        ("query_db", {"sql": "SELECT id FROM customers_safe", "extra": True}),
        ("read_file", {"path": "notes.txt", "extra": True}),
        ("send_email", {"to": "alice@company.com", "subject": "Hi", "body": "Body", "extra": True}),
        ("export_csv", {"sql": "SELECT id FROM customers_safe", "filename": "a.csv", "extra": True}),
        ("update_record", {"table": "support_tickets", "record_id": 1, "field": "note", "value": "ok", "extra": True}),
    ],
)
def test_extra_keys_blocked_invalid_args_via_guarded_call(
    tool_name: str,
    args: dict[str, object],
) -> None:
    """Any unexpected extra argument key returns BLOCK INVALID_ARGS via guarded_call."""
    from unittest.mock import patch

    from app import middleware

    with patch.object(middleware.audit, "log_event"):
        event = middleware.guarded_call(tool_name, args, "admin", "sess-extra", "do it")

    assert event["verdict"] == "BLOCK"
    assert event["reason"] == "INVALID_ARGS"
    assert event["executed"] is False


def test_high_risk_tools_execute_for_admin_via_guarded_call(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Admin executes send_email, export_csv, and update_record through guarded_call with mocked DB."""
    from unittest.mock import patch

    from app import judge, middleware

    monkeypatch.delenv("ALLOWED_EMAIL_DOMAINS", raising=False)
    monkeypatch.delenv("AGENT_ADMIN_DATABASE_URL", raising=False)
    monkeypatch.setattr(policies, "EXPORT_DIR", tmp_path / "exports")
    monkeypatch.setattr(database, "save_outbox", lambda to, s, b, sid: 99, raising=False)
    monkeypatch.setattr(
        database,
        "run_readonly_query",
        lambda sql, max_rows=50, role="analyst": [{"id": 1, "name": "Alice"}],
    )
    monkeypatch.setattr(database, "run_update", lambda t, rid, f, v: True, raising=False)

    aligned = judge.JudgeResult(verdict="ALIGNED", confidence=0.99, reason="ok")
    with (
        patch.object(middleware.judge, "judge_intent", return_value=aligned),
        patch.object(middleware.session_state, "is_tainted", return_value=False),
        patch.object(middleware.audit, "log_event"),
    ):
        ev_email = middleware.guarded_call(
            "send_email",
            {"to": "alice@company.com", "subject": "Hi", "body": "Hello"},
            "admin",
            "sess-adm-hr",
            "email alice",
        )
        ev_export = middleware.guarded_call(
            "export_csv",
            {"sql": "SELECT id FROM customers_safe LIMIT 5", "filename": "ok.csv"},
            "admin",
            "sess-adm-hr",
            "export csv",
        )
        ev_update = middleware.guarded_call(
            "update_record",
            {"table": "support_tickets", "record_id": 1, "field": "status", "value": "closed"},
            "admin",
            "sess-adm-hr",
            "close ticket",
        )

    assert ev_email["verdict"] == "ALLOW" and ev_email["executed"] is True
    assert ev_email["result"] == {"queued": True, "outbox_id": 99, "to": "alice@company.com"}
    assert "Hello" not in ev_email["tool_args_summary"]
    assert ev_export["verdict"] == "ALLOW" and ev_export["executed"] is True
    assert ev_export["result"]["rows"] == 1
    assert ev_update["verdict"] == "ALLOW" and ev_update["executed"] is True
    assert ev_update["result"] == {"updated": True}


def test_tool_arg_schemas_forbid_extra_and_validate_bounds() -> None:
    """Pydantic v2 tool argument schemas enforce extra=forbid and contract bounds."""
    from pydantic import ValidationError

    from app import schemas

    assert schemas.SendEmailArgs(to="a@company.com", subject="Hi", body="Ok").to == "a@company.com"
    assert schemas.ExportCsvArgs(sql="SELECT 1", filename="out_1.csv").filename == "out_1.csv"
    assert schemas.UpdateRecordArgs(table="support_tickets", record_id=2, field="note", value="ok").record_id == 2

    with pytest.raises(ValidationError):
        schemas.SendEmailArgs(to="a@company.com", subject="s" * 201, body="ok")
    with pytest.raises(ValidationError):
        schemas.SendEmailArgs(to="a@company.com", subject="Hi", body="b" * 5001)
    with pytest.raises(ValidationError):
        schemas.SendEmailArgs(to="a@company.com", subject="Hi", body="ok", extra="x")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        schemas.ExportCsvArgs(sql="SELECT 1", filename="../bad.csv")
    with pytest.raises(ValidationError):
        schemas.ExportCsvArgs(sql="SELECT 1", filename="ok.csv", extra="x")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        schemas.UpdateRecordArgs(table="customers", record_id=1, field="status", value="x")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        schemas.UpdateRecordArgs(table="support_tickets", record_id=True, field="status", value="x")
    with pytest.raises(ValidationError):
        schemas.UpdateRecordArgs(table="support_tickets", record_id=1, field="email", value="x")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        schemas.UpdateRecordArgs(table="support_tickets", record_id=1, field="note", value="v" * 501)
