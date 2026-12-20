"""Unit tests for scripts/init_db.py and scripts/check_privileges.py."""

from __future__ import annotations

import types
from pathlib import Path
from typing import Any

import pytest

from scripts import check_privileges, init_db

FAKE_ADMIN_URL = "postgresql://postgres:fake_admin_pw@db.invalid:5432/postgres"


class FakeDriverError(Exception):
    """Stand-in for psycopg.Error."""

    def __init__(self, message: str, sqlstate: str | None = None) -> None:
        super().__init__(message)
        self.sqlstate = sqlstate


class FakeOperationalError(FakeDriverError):
    """Stand-in for psycopg.OperationalError."""


# ---------------------------------------------------------------------------
# scripts/init_db.py tests
# ---------------------------------------------------------------------------


def test_init_database_applies_sql_in_order_and_commits_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SQL files execute in schema -> views -> roles -> seed order in one transaction."""
    db_dir = tmp_path / "db"
    db_dir.mkdir()
    for rel_path in init_db.SQL_FILES:
        (tmp_path / rel_path).write_text(f"-- {rel_path}\nSELECT 1;", encoding="utf-8")

    executed: list[str] = []
    state = {"commits": 0, "rollbacks": 0, "closed": False}

    class FakeCursor:
        def __enter__(self) -> FakeCursor:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def execute(self, sql: str) -> None:
            executed.append(sql)

    class FakeConn:
        def __enter__(self) -> FakeConn:
            return self

        def __exit__(self, *args: Any) -> None:
            state["closed"] = True

        def cursor(self) -> FakeCursor:
            return FakeCursor()

        def commit(self) -> None:
            state["commits"] += 1

        def rollback(self) -> None:
            state["rollbacks"] += 1

    def fake_connect(url: str, **kwargs: Any) -> FakeConn:
        assert url == FAKE_ADMIN_URL
        assert kwargs["autocommit"] is False
        assert kwargs["connect_timeout"] == init_db.CONNECT_TIMEOUT_SECONDS
        return FakeConn()

    monkeypatch.setenv("ADMIN_DATABASE_URL", FAKE_ADMIN_URL)
    monkeypatch.setattr(
        init_db,
        "psycopg",
        types.SimpleNamespace(
            connect=fake_connect,
            Error=FakeDriverError,
            OperationalError=FakeOperationalError,
        ),
    )

    applied = init_db.init_database(repo_root=tmp_path)
    assert applied == list(init_db.SQL_FILES)
    assert [s.splitlines()[0] for s in executed] == [f"-- {p}" for p in init_db.SQL_FILES]
    assert state["commits"] == 1
    assert state["rollbacks"] == 0
    assert state["closed"] is True


def test_init_database_rolls_back_and_hides_credentials_on_sql_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SQL failure aborts remaining scripts, rolls back, and never leaks ADMIN_DATABASE_URL."""
    db_dir = tmp_path / "db"
    db_dir.mkdir()
    for rel_path in init_db.SQL_FILES:
        (tmp_path / rel_path).write_text(f"-- {rel_path}\nSELECT 1;", encoding="utf-8")

    executed: list[str] = []
    state = {"commits": 0, "rollbacks": 0}

    class FakeCursor:
        def __enter__(self) -> FakeCursor:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def execute(self, sql: str) -> None:
            executed.append(sql)
            if "db/roles.sql" in sql:
                raise FakeDriverError(f"boom {FAKE_ADMIN_URL}", sqlstate="42501")

    class FakeConn:
        def __enter__(self) -> FakeConn:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def cursor(self) -> FakeCursor:
            return FakeCursor()

        def commit(self) -> None:
            state["commits"] += 1

        def rollback(self) -> None:
            state["rollbacks"] += 1

    monkeypatch.setenv("ADMIN_DATABASE_URL", FAKE_ADMIN_URL)
    monkeypatch.setattr(
        init_db,
        "psycopg",
        types.SimpleNamespace(
            connect=lambda url, **kw: FakeConn(),
            Error=FakeDriverError,
            OperationalError=FakeOperationalError,
        ),
    )

    with pytest.raises(init_db.InitDbError) as exc_info:
        init_db.init_database(repo_root=tmp_path)

    msg = str(exc_info.value)
    assert "db/roles.sql" in msg
    assert "42501" in msg
    assert "fake_admin_pw" not in msg
    assert "db.invalid" not in msg
    assert len(executed) == 3  # seed.sql never executed
    assert state["commits"] == 0
    assert state["rollbacks"] == 1


def test_init_database_missing_env_file_and_driver(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing SQL file, missing URL, bad scheme, or missing psycopg fail safely."""
    with pytest.raises(init_db.InitDbError, match="not found"):
        init_db.init_database(repo_root=tmp_path)

    db_dir = tmp_path / "db"
    db_dir.mkdir()
    for rel_path in init_db.SQL_FILES:
        (tmp_path / rel_path).write_text("SELECT 1;", encoding="utf-8")

    monkeypatch.setattr(init_db, "psycopg", None)
    with pytest.raises(init_db.InitDbError, match="psycopg"):
        init_db.init_database(repo_root=tmp_path)

    monkeypatch.setattr(
        init_db,
        "psycopg",
        types.SimpleNamespace(connect=None, Error=FakeDriverError, OperationalError=FakeOperationalError),
    )
    monkeypatch.delenv("ADMIN_DATABASE_URL", raising=False)
    with pytest.raises(init_db.InitDbError, match="ADMIN_DATABASE_URL"):
        init_db.init_database(repo_root=tmp_path)

    monkeypatch.setenv("ADMIN_DATABASE_URL", "http://bad-scheme")
    with pytest.raises(init_db.InitDbError, match="scheme"):
        init_db.init_database(repo_root=tmp_path)


def test_init_db_main_exit_codes(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """main() returns 0 on success and 1 on InitDbError."""
    monkeypatch.setattr(init_db, "load_dotenv", lambda **kw: None)
    monkeypatch.setattr(init_db, "init_database", lambda: list(init_db.SQL_FILES))
    assert init_db.main() == 0
    assert "4 scripts applied" in capsys.readouterr().out

    def fail_init() -> list[str]:
        raise init_db.InitDbError("ADMIN_DATABASE_URL is not configured.")

    monkeypatch.setattr(init_db, "init_database", fail_init)
    assert init_db.main() == 1
    assert "ERROR:" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# scripts/check_privileges.py tests
# ---------------------------------------------------------------------------


class FakeCatalogState:
    """Mutable catalog backing fake PostgreSQL privilege queries."""

    def __init__(self) -> None:
        self.roles: dict[str, dict[str, bool]] = {
            "agent_readonly": dict(check_privileges.EXPECTED_ROLE_FLAGS),
            "agent_admin_readonly": dict(check_privileges.EXPECTED_ROLE_FLAGS),
            "agent_writer": dict(check_privileges.EXPECTED_ROLE_FLAGS),
        }
        self.tables_exist: set[str] = set(check_privileges.ROLE_TABLE_EXPECTATIONS["agent_readonly"])
        self.table_privs: dict[tuple[str, str, str], bool] = {}
        for role, table_map in check_privileges.ROLE_TABLE_EXPECTATIONS.items():
            for table, allowed in table_map.items():
                for priv in check_privileges.TABLE_PRIVILEGES:
                    self.table_privs[(role, table, priv)] = priv in allowed
        self.col_update: dict[str, bool] = {
            col: True for col in check_privileges.APPROVALS_UPDATE_ALLOWED_COLUMNS
        }
        for col in check_privileges.APPROVALS_UPDATE_DENIED_COLUMNS:
            self.col_update[col] = False
        self.db_connect = {"agent_readonly": True, "agent_admin_readonly": True, "agent_writer": True}
        self.schema_usage = {"agent_readonly": True, "agent_admin_readonly": True, "agent_writer": True}
        self.schema_create = {"agent_readonly": False, "agent_admin_readonly": False, "agent_writer": False}
        self.seq_privs: dict[tuple[str, str, str], bool] = {}
        self.read_only_used = False
        self.rolled_back = False


def _install_fake_catalog(
    monkeypatch: pytest.MonkeyPatch,
    catalog: FakeCatalogState,
) -> None:
    class FakeCursor:
        def __init__(self) -> None:
            self._row: dict[str, Any] | None = None

        def __enter__(self) -> FakeCursor:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
            normalized = " ".join(sql.split())
            if "FROM pg_roles" in normalized:
                (role_name,) = params or ()
                self._row = catalog.roles.get(role_name)
                return
            if "has_database_privilege" in normalized:
                r1, r2, r3 = params or ()
                assert r1 == r2 == r3
                self._row = {
                    "db_connect": catalog.db_connect.get(r1, False),
                    "schema_usage": catalog.schema_usage.get(r1, False),
                    "schema_create": catalog.schema_create.get(r1, False),
                }
                return
            if "to_regclass('public.approvals')" in normalized:
                self._row = {"reg": "approvals" if "public.approvals" in catalog.tables_exist else None}
                return
            if "to_regclass(%s)" in normalized:
                (table_name,) = params or ()
                self._row = {"reg": table_name if table_name in catalog.tables_exist else None}
                return
            if "has_table_privilege" in normalized:
                role_name, table_name, priv = params or ()
                self._row = {"allowed": catalog.table_privs.get((role_name, table_name, priv), False)}
                return
            if "has_column_privilege" in normalized:
                (col_name,) = params or ()
                self._row = {"allowed": catalog.col_update.get(col_name, False)}
                return
            if "pg_get_serial_sequence" in normalized:
                table_name, col_name = params or ()
                short = table_name.split(".")[-1]
                self._row = {"seq_name": f"public.{short}_{col_name}_seq"}
                return
            if "has_sequence_privilege" in normalized:
                role_name, seq_name, priv = params or ()
                self._row = {"allowed": catalog.seq_privs.get((role_name, seq_name, priv), False)}
                return
            raise AssertionError(f"Unexpected SQL in fake catalog: {sql}")

        def fetchone(self) -> dict[str, Any] | None:
            return self._row

    class FakeConn:
        def __init__(self) -> None:
            self.read_only = False

        def __enter__(self) -> FakeConn:
            return self

        def __exit__(self, *args: Any) -> None:
            catalog.read_only_used = self.read_only

        def cursor(self) -> FakeCursor:
            return FakeCursor()

        def rollback(self) -> None:
            catalog.rolled_back = True

    def fake_connect(url: str, **kwargs: Any) -> FakeConn:
        assert url == FAKE_ADMIN_URL
        assert kwargs["row_factory"] is dict_row_sentinel
        assert kwargs["autocommit"] is False
        return FakeConn()

    dict_row_sentinel = object()
    monkeypatch.setenv("ADMIN_DATABASE_URL", FAKE_ADMIN_URL)
    monkeypatch.setattr(check_privileges, "load_dotenv", lambda **kw: None)
    monkeypatch.setattr(check_privileges, "dict_row", dict_row_sentinel)
    monkeypatch.setattr(
        check_privileges,
        "psycopg",
        types.SimpleNamespace(
            connect=fake_connect,
            Error=FakeDriverError,
            OperationalError=FakeOperationalError,
        ),
    )


def test_check_privileges_passes_for_expected_least_privilege_matrix(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Matching db/roles.sql permissions return exit code 0 and read-only session."""
    catalog = FakeCatalogState()
    _install_fake_catalog(monkeypatch, catalog)

    exit_code = check_privileges.main()
    output = capsys.readouterr().out
    assert exit_code == 0
    assert "[FAIL]" not in output
    assert "0 failed" in output
    assert catalog.read_only_used is True
    assert catalog.rolled_back is True


def test_check_privileges_detects_overbroad_or_missing_permissions(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Any dangerous grant, role flag violation, or column leak causes non-zero exit."""
    catalog = FakeCatalogState()
    catalog.roles["agent_readonly"]["rolsuper"] = True
    catalog.table_privs[("agent_readonly", "public.customers", "SELECT")] = True
    catalog.table_privs[("agent_readonly", "public.customers_safe", "INSERT")] = True
    catalog.table_privs[("agent_writer", "public.security_events", "DELETE")] = True
    catalog.table_privs[("agent_writer", "public.secrets", "SELECT")] = True
    catalog.table_privs[("agent_writer", "public.approvals", "UPDATE")] = True
    catalog.col_update["args"] = True
    catalog.seq_privs[("agent_writer", "public.customers_id_seq", "USAGE")] = True
    _install_fake_catalog(monkeypatch, catalog)

    exit_code = check_privileges.main()
    output = capsys.readouterr().out
    assert exit_code == 1
    assert "[FAIL] role:agent_readonly:rolsuper" in output
    assert "[FAIL] table:agent_readonly:public.customers:SELECT" in output
    assert "[FAIL] table:agent_readonly:public.customers_safe:INSERT" in output
    assert "[FAIL] table:agent_writer:public.security_events:DELETE" in output
    assert "[FAIL] table:agent_writer:public.secrets:SELECT" in output
    assert "[FAIL] table:agent_writer:public.approvals:UPDATE" in output
    assert "[FAIL] column:agent_writer:public.approvals.args:UPDATE" in output
    assert "[FAIL] sequence:agent_writer:public.customers_id_seq:USAGE" in output


def test_check_privileges_reports_missing_role_and_hides_credentials(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Missing role returns exit code 1; connection errors never leak ADMIN_DATABASE_URL."""
    catalog = FakeCatalogState()
    del catalog.roles["agent_writer"]
    _install_fake_catalog(monkeypatch, catalog)

    assert check_privileges.main() == 1
    assert "[FAIL] role:agent_writer:exists" in capsys.readouterr().out

    def fail_connect(url: str, **kwargs: Any) -> Any:
        raise FakeOperationalError(f"cannot connect {url}")

    monkeypatch.setattr(check_privileges.psycopg, "connect", fail_connect)
    assert check_privileges.main() == 1
    err = capsys.readouterr().err
    assert "fake_admin_pw" not in err
    assert "db.invalid" not in err
