"""Unit tests for app/policies.py (RBAC, arg validation, SQL stub, and path checks)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app import policies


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
def test_query_db_dispatches_to_sql_stub(role: str) -> None:
    """query_db currently dispatches to the SQL stub returning SQL_PARSE_ERROR."""
    decision = policies.check_tool_call(
        role, "query_db", {"sql": "SELECT id FROM customers_safe"}
    )
    assert decision == policies.Decision(
        verdict="BLOCK", reason="SQL_PARSE_ERROR", layer="SQL"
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
