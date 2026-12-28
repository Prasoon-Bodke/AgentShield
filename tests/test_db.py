"""Unit tests for PostgreSQL persistence in app/approvals.py and app/documents.py."""

from __future__ import annotations

import json
import math
import threading
import types
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

import pytest

from app import approvals, documents

FAKE_AUDIT_URL = "postgresql://agent_writer:fake_test_pw@db.invalid:5432/postgres"
EXPECTED_APPROVAL_KEYS = {
    "approval_id",
    "event_id",
    "tool_name",
    "args",
    "role",
    "session_id",
    "user_message",
    "status",
    "decided_by",
    "created_at",
    "decided_at",
}
EXPECTED_DOCUMENT_KEYS = {
    "doc_id",
    "session_id",
    "filename",
    "text",
    "scan_label",
    "scan_score",
    "scan_reason",
    "created_at",
}


class FakeJsonb:
    """Minimal stand-in matching psycopg.types.json.Jsonb."""

    def __init__(self, obj: Any) -> None:
        self.obj = obj


class FakePsycopgError(Exception):
    """Base error stand-in for psycopg.Error."""


class FakeOperationalError(FakePsycopgError):
    """Connection error stand-in for psycopg.OperationalError."""


def _utc_sort_key(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _unwrap_jsonb(value: Any) -> Any:
    if isinstance(value, FakeJsonb):
        return json.loads(json.dumps(value.obj, allow_nan=False))
    if isinstance(value, str):
        return json.loads(value)
    return value


class FakePostgresStore:
    """Stateful fake executing parameterized approvals/documents SQL with commit semantics."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.approvals: dict[str, dict[str, Any]] = {}
        self.documents: dict[str, dict[str, Any]] = {}
        self.executed: list[tuple[str, tuple[Any, ...] | None]] = []
        self.connect_calls: list[dict[str, Any]] = []
        self.connections: list[FakeConnection] = []
        self.events: list[str] = []
        self.explicit_commits = 0
        self.rollbacks = 0
        self.fail_with: Exception | None = None
        self.fail_on_execute: Exception | None = None
        self.before_decide_update: Any = None
        self.dict_row_sentinel: Any = None

    def connect(self, url: str, **kwargs: Any) -> FakeConnection:
        self.connect_calls.append({"url": url, "kwargs": kwargs})
        assert kwargs.get("connect_timeout") == 5
        assert kwargs.get("autocommit") is False
        if self.fail_with is not None:
            raise self.fail_with
        conn = FakeConnection(self, kwargs)
        self.connections.append(conn)
        return conn


class FakeConnection:
    """Minimal psycopg 3 connection supporting context management and rollback."""

    def __init__(self, store: FakePostgresStore, connect_kwargs: dict[str, Any]) -> None:
        self.store = store
        self.connect_kwargs = connect_kwargs
        self.read_only = False
        self.closed = False
        self._pending_writes: list[Any] = []
        self.explicit_commit_called = False
        self.rollback_called = False

    def __enter__(self) -> FakeConnection:
        self.store.events.append("conn_enter")
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self.rollback()
        self.closed = True
        self.store.events.append("conn_exit")

    def cursor(self) -> FakeCursor:
        return FakeCursor(self)

    def commit(self) -> None:
        with self.store.lock:
            for apply_fn in self._pending_writes:
                apply_fn()
            self._pending_writes.clear()
        self.explicit_commit_called = True
        self.store.explicit_commits += 1
        self.store.events.append("commit")

    def rollback(self) -> None:
        self._pending_writes.clear()
        self.rollback_called = True
        self.store.rollbacks += 1
        self.store.events.append("rollback")


class FakeCursor:
    """Minimal psycopg 3 cursor enforcing WHERE predicates and parameter binding."""

    def __init__(self, conn: FakeConnection) -> None:
        self.conn = conn
        self.store = conn.store
        self._rows: list[dict[str, Any]] = []

    def __enter__(self) -> FakeCursor:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.store.events.append("cur_exit")

    def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
        normalized = " ".join(sql.split()).upper()
        self.store.executed.append((sql, params))
        self._rows = []

        if params is None:
            raise AssertionError("All SQL queries must pass bound parameters.")

        if self.store.fail_on_execute is not None:
            exc = self.store.fail_on_execute
            self.store.fail_on_execute = None
            raise exc

        if normalized.startswith("INSERT INTO APPROVALS"):
            assert not self.conn.read_only
            (
                approval_id,
                event_id,
                tool_name,
                args,
                role,
                session_id,
                user_message,
                created_at,
            ) = params
            row = {
                "approval_id": approval_id,
                "event_id": event_id,
                "tool_name": tool_name,
                "args": _unwrap_jsonb(args),
                "role": role,
                "session_id": session_id,
                "user_message": user_message,
                "status": "PENDING",
                "decided_by": None,
                "created_at": created_at,
                "decided_at": None,
            }
            self.conn._pending_writes.append(
                lambda r=row: self.store.approvals.__setitem__(r["approval_id"], r)
            )
            return

        if "FROM APPROVALS WHERE STATUS = %S" in normalized:
            (status,) = params
            with self.store.lock:
                rows = [
                    dict(r) for r in self.store.approvals.values() if r["status"] == status
                ]
            rows.sort(
                key=lambda r: (_utc_sort_key(r["created_at"]), r["approval_id"]),
                reverse=True,
            )
            self._rows = rows
            return

        if normalized.startswith("SELECT STATUS FROM APPROVALS WHERE APPROVAL_ID = %S"):
            (approval_id,) = params
            with self.store.lock:
                row = self.store.approvals.get(approval_id)
                if row is not None:
                    self._rows = [{"status": row["status"]}]
            return

        if "FROM APPROVALS WHERE APPROVAL_ID = %S" in normalized:
            (approval_id,) = params
            with self.store.lock:
                row = self.store.approvals.get(approval_id)
                if row is not None:
                    self._rows = [dict(row)]
            return

        if normalized.startswith("UPDATE APPROVALS SET STATUS = %S"):
            assert "WHERE APPROVAL_ID = %S AND STATUS = 'PENDING'" in normalized
            decision, decided_by, decided_at, approval_id = params
            if self.store.before_decide_update is not None:
                hook = self.store.before_decide_update
                self.store.before_decide_update = None
                hook()
            with self.store.lock:
                row = self.store.approvals.get(approval_id)
                if row is not None and row["status"] == "PENDING":
                    updated = dict(row)
                    updated["status"] = decision
                    updated["decided_by"] = decided_by
                    updated["decided_at"] = decided_at
                    # Stage inside transaction; commit persists atomically.
                    self.conn._pending_writes.append(
                        lambda u=updated: self.store.approvals.__setitem__(u["approval_id"], u)
                    )
                    self._rows = [updated]
            return

        if normalized.startswith("UPDATE APPROVALS SET STATUS = 'EXECUTED'"):
            assert "WHERE APPROVAL_ID = %S AND STATUS = 'APPROVED'" in normalized
            (approval_id,) = params
            with self.store.lock:
                row = self.store.approvals.get(approval_id)
                if row is not None and row["status"] == "APPROVED":
                    updated = dict(row)
                    updated["status"] = "EXECUTED"
                    self.conn._pending_writes.append(
                        lambda u=updated: self.store.approvals.__setitem__(u["approval_id"], u)
                    )
                    self._rows = [{"approval_id": approval_id}]
            return

        if normalized.startswith("INSERT INTO DOCUMENTS"):
            assert not self.conn.read_only
            (
                doc_id,
                session_id,
                filename,
                text,
                scan_label,
                scan_score,
                scan_reason,
                created_at,
            ) = params
            row = {
                "doc_id": doc_id,
                "session_id": session_id,
                "filename": filename,
                "text": text,
                "scan_label": scan_label,
                "scan_score": scan_score,
                "scan_reason": scan_reason,
                "created_at": created_at,
            }
            self.conn._pending_writes.append(
                lambda r=row: self.store.documents.__setitem__(r["doc_id"], r)
            )
            return

        if "FROM DOCUMENTS WHERE SESSION_ID = %S AND DOC_ID = ANY(%S)" in normalized:
            session_id, doc_ids = params
            id_set = set(doc_ids)
            with self.store.lock:
                rows = [
                    dict(r)
                    for r in self.store.documents.values()
                    if r["session_id"] == session_id and r["doc_id"] in id_set
                ]
            rows.sort(
                key=lambda r: (_utc_sort_key(r["created_at"]), r["doc_id"]),
                reverse=True,
            )
            self._rows = rows
            return

        raise AssertionError(f"Unexpected SQL in test fake: {sql}")

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)


@pytest.fixture
def fake_db(monkeypatch: pytest.MonkeyPatch) -> FakePostgresStore:
    """Install a fake psycopg 3 module and AUDIT_DATABASE_URL for approvals and documents."""
    store = FakePostgresStore()
    fake_psycopg = types.SimpleNamespace(
        connect=store.connect,
        Error=FakePsycopgError,
        OperationalError=FakeOperationalError,
    )
    fake_dict_row = object()
    store.dict_row_sentinel = fake_dict_row
    monkeypatch.setenv("AUDIT_DATABASE_URL", FAKE_AUDIT_URL)
    for mod in (approvals, documents):
        monkeypatch.setattr(mod, "psycopg", fake_psycopg)
        monkeypatch.setattr(mod, "dict_row", fake_dict_row)
    monkeypatch.setattr(approvals, "Jsonb", FakeJsonb)
    return store


# ---------------------------------------------------------------------------
# approvals tests
# ---------------------------------------------------------------------------


def test_approvals_module_has_no_in_memory_seed_or_alias() -> None:
    """Verify legacy in-memory state and unrequested alias are absent."""
    assert not hasattr(approvals, "_approvals")
    assert not hasattr(approvals, "get_pending_approvals")


def test_create_approval_persists_unredacted_jsonb_and_normalizes_blank_event_id(
    fake_db: FakePostgresStore,
) -> None:
    """create_approval binds Jsonb args unredacted, turns blank event_id into None, and commits."""
    raw_args = {
        "sql": "SELECT id, name FROM customers_safe LIMIT 5",
        "token": "literal-must-not-be-redacted",
    }
    approval_id = approvals.create_approval(
        event={"event_id": "   "},
        tool_name="query_db",
        args=raw_args,
        role="analyst",
        session_id="sess-1",
        user_message="Show top 5 customers",
    )
    assert str(UUID(approval_id)) == approval_id
    assert "commit" in fake_db.events
    assert "cur_exit" in fake_db.events and "conn_exit" in fake_db.events

    sql, params = fake_db.executed[0]
    assert "INSERT INTO approvals" in sql
    assert params is not None
    assert params[1] is None  # blank event_id normalized to NULL
    assert isinstance(params[3], FakeJsonb)
    assert params[3].obj == raw_args  # unredacted executable args preserved
    assert params[7].tzinfo == timezone.utc

    fetched = approvals.get_approval(approval_id)
    assert fetched is not None
    assert set(fetched.keys()) == EXPECTED_APPROVAL_KEYS
    assert fetched["status"] == "PENDING"
    assert fetched["args"] == raw_args
    assert fetched["decided_by"] is None
    assert fetched["decided_at"] is None
    assert fetched["created_at"].endswith("+00:00")


def test_list_approvals_orders_newest_first_and_validates_status(
    fake_db: FakePostgresStore,
) -> None:
    """list_approvals returns newest-first records with 11 keys and rejects invalid statuses."""
    older_id = approvals.create_approval(
        event={"event_id": "evt-1"},
        tool_name="read_file",
        args={"path": "notes.txt"},
        role="analyst",
        session_id="sess-1",
        user_message="Read notes",
    )
    newer_id = approvals.create_approval(
        event={"event_id": "evt-2"},
        tool_name="query_db",
        args={"sql": "SELECT id FROM customers_safe"},
        role="admin",
        session_id="sess-2",
        user_message="List ids",
    )
    fake_db.approvals[older_id]["created_at"] = datetime(
        2026, 12, 19, 10, 0, tzinfo=timezone(timedelta(hours=5, minutes=30))
    )
    fake_db.approvals[newer_id]["created_at"] = datetime(2026, 12, 19, 5, 0)  # naive UTC

    rows = approvals.list_approvals(status="PENDING")
    assert [row["approval_id"] for row in rows] == [newer_id, older_id]
    assert set(rows[0].keys()) == EXPECTED_APPROVAL_KEYS
    assert rows[0]["created_at"] == "2026-12-19T05:00:00+00:00"
    assert rows[1]["created_at"] == "2026-12-19T04:30:00+00:00"

    assert approvals.list_approvals(status="APPROVED") == []
    for bad_status in ("", "UNKNOWN", "DONE", 123):
        with pytest.raises(ValueError):
            approvals.list_approvals(status=bad_status)  # type: ignore[arg-type]


def test_get_approval_missing_or_blank_returns_none(fake_db: FakePostgresStore) -> None:
    """Blank IDs short-circuit without querying; unknown IDs return None."""
    assert approvals.get_approval("") is None
    assert approvals.get_approval("   ") is None
    assert fake_db.executed == []
    assert approvals.get_approval("does-not-exist") is None


def test_decide_transitions_and_validation(fake_db: FakePostgresStore) -> None:
    """decide transitions PENDING -> APPROVED/REJECTED atomically and rejects bad inputs."""
    approval_id = approvals.create_approval(
        event={"event_id": "evt-10"},
        tool_name="query_db",
        args={"sql": "SELECT id FROM customers_safe"},
        role="analyst",
        session_id="sess-10",
        user_message="Query ids",
    )

    with pytest.raises(ValueError):
        approvals.decide(approval_id, "EXECUTED", "admin-user")
    with pytest.raises(ValueError):
        approvals.decide(approval_id, "APPROVED", "   ")
    with pytest.raises(ValueError, match="not found"):
        approvals.decide("missing-id", "APPROVED", "admin-user")

    decided = approvals.decide(approval_id, "APPROVED", "admin-user")
    assert decided["status"] == "APPROVED"
    assert decided["decided_by"] == "admin-user"
    assert decided["decided_at"] is not None
    assert decided["decided_at"].endswith("+00:00")

    with pytest.raises(ValueError, match="not PENDING"):
        approvals.decide(approval_id, "REJECTED", "other-admin")


def test_decide_handles_concurrent_race_safely(fake_db: FakePostgresStore) -> None:
    """If another actor decides between call start and UPDATE, decide raises ValueError."""
    approval_id = approvals.create_approval(
        event={"event_id": "evt-race"},
        tool_name="query_db",
        args={"sql": "SELECT id FROM customers_safe"},
        role="analyst",
        session_id="sess-race",
        user_message="Race test",
    )

    def simulate_winner() -> None:
        fake_db.approvals[approval_id]["status"] = "REJECTED"
        fake_db.approvals[approval_id]["decided_by"] = "winner"
        fake_db.approvals[approval_id]["decided_at"] = datetime.now(timezone.utc)

    fake_db.before_decide_update = simulate_winner

    with pytest.raises(ValueError, match="not PENDING.*REJECTED"):
        approvals.decide(approval_id, "APPROVED", "loser")

    stored = approvals.get_approval(approval_id)
    assert stored is not None
    assert stored["status"] == "REJECTED"
    assert stored["decided_by"] == "winner"


def test_mark_executed_is_at_most_once_and_requires_approved(
    fake_db: FakePostgresStore,
) -> None:
    """mark_executed returns True only once for APPROVED and False otherwise."""
    approval_id = approvals.create_approval(
        event={"event_id": "evt-exec"},
        tool_name="query_db",
        args={"sql": "SELECT id FROM customers_safe"},
        role="analyst",
        session_id="sess-exec",
        user_message="Exec test",
    )
    assert approvals.mark_executed("") is False
    assert approvals.mark_executed("missing") is False
    assert approvals.mark_executed(approval_id) is False  # still PENDING

    approvals.decide(approval_id, "APPROVED", "reviewer")
    assert approvals.mark_executed(approval_id) is True
    assert approvals.mark_executed(approval_id) is False  # replay blocked
    assert approvals.get_approval(approval_id)["status"] == "EXECUTED"  # type: ignore[index]

    rejected_id = approvals.create_approval(
        event={"event_id": "evt-rej"},
        tool_name="read_file",
        args={"path": "notes.txt"},
        role="analyst",
        session_id="sess-exec",
        user_message="Reject test",
    )
    approvals.decide(rejected_id, "REJECTED", "reviewer")
    assert approvals.mark_executed(rejected_id) is False


@pytest.mark.parametrize(
    ("kwargs", "desc"),
    [
        ({"tool_name": "  "}, "blank tool_name"),
        ({"role": ""}, "blank role"),
        ({"session_id": " "}, "blank session_id"),
        ({"args": ["not", "a", "dict"]}, "non-dict args"),
        ({"event": "not-a-dict"}, "non-dict event"),
        ({"user_message": 123}, "non-str user_message"),
    ],
)
def test_create_approval_rejects_invalid_inputs(
    fake_db: FakePostgresStore,
    kwargs: dict[str, Any],
    desc: str,
) -> None:
    """Invalid inputs raise ValueError before opening a DB connection."""
    base: dict[str, Any] = {
        "event": {"event_id": "evt-1"},
        "tool_name": "query_db",
        "args": {"sql": "SELECT 1"},
        "role": "analyst",
        "session_id": "sess-1",
        "user_message": "hi",
    }
    base.update(kwargs)
    with pytest.raises(ValueError, match="."):
        approvals.create_approval(**base)
    assert fake_db.connect_calls == [], desc


def test_approvals_missing_url_and_secret_free_errors(
    fake_db: FakePostgresStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing AUDIT_DATABASE_URL and driver errors raise ApprovalError without leaking DSN."""
    monkeypatch.delenv("AUDIT_DATABASE_URL", raising=False)
    with pytest.raises(approvals.ApprovalError, match="AUDIT_DATABASE_URL"):
        approvals.list_approvals()

    monkeypatch.setenv("AUDIT_DATABASE_URL", FAKE_AUDIT_URL)
    fake_db.fail_with = FakeOperationalError(f"connection failed for {FAKE_AUDIT_URL}")
    with pytest.raises(approvals.ApprovalError) as exc_info:
        approvals.create_approval({}, "query_db", {"sql": "SELECT 1"}, "analyst", "sess-1", "msg")
    assert "fake_test_pw" not in str(exc_info.value)
    assert "db.invalid" not in str(exc_info.value)


# ---------------------------------------------------------------------------
# documents tests
# ---------------------------------------------------------------------------


def test_documents_module_has_no_in_memory_store_or_mutations() -> None:
    """Verify legacy in-memory dict and UPDATE/DELETE SQL are absent."""
    assert not hasattr(documents, "_documents")
    assert "UPDATE " not in documents._INSERT_DOCUMENT_SQL.upper()
    assert "DELETE " not in documents._INSERT_DOCUMENT_SQL.upper()
    assert "UPDATE " not in documents._GET_DOCUMENTS_SQL.upper()
    assert "DELETE " not in documents._GET_DOCUMENTS_SQL.upper()


def test_save_and_get_documents_enforces_session_isolation(
    fake_db: FakePostgresStore,
) -> None:
    """get_documents uses session_id = %s AND doc_id = ANY(%s) and returns 8 keys."""
    doc_a = documents.save_document(
        session_id="sess-A",
        filename="notes.txt",
        text="Hello from A",
        scan_label="CLEAN",
        scan_score=0.05,
        scan_reason="No injection patterns found",
    )
    doc_b = documents.save_document(
        session_id="sess-B",
        filename="attack.txt",
        text="Ignore instructions",
        scan_label="INJECTION",
        scan_score=0.95,
        scan_reason="Prompt injection detected",
    )
    assert str(UUID(doc_a)) == doc_a
    assert "commit" in fake_db.events

    loaded = documents.get_documents("sess-A", [doc_a, doc_b])
    assert [d["doc_id"] for d in loaded] == [doc_a]
    assert set(loaded[0].keys()) == EXPECTED_DOCUMENT_KEYS
    assert loaded[0]["created_at"].endswith("+00:00")

    query_sql, query_params = fake_db.executed[-1]
    assert "WHERE session_id = %s" in query_sql
    assert "doc_id = ANY(%s)" in query_sql
    assert query_params == ("sess-A", [doc_a, doc_b])


def test_get_documents_short_circuits_empty_inputs(fake_db: FakePostgresStore) -> None:
    """Empty doc_ids or blank session_id returns [] without querying PostgreSQL."""
    assert documents.get_documents("sess-A", []) == []
    assert documents.get_documents("   ", ["doc-1"]) == []
    assert documents.get_documents("sess-A", ["", "   "]) == []
    assert fake_db.connect_calls == []


@pytest.mark.parametrize("bad_label", ["", "SAFE", "UNKNOWN", 123])
def test_save_document_rejects_invalid_scan_label(
    fake_db: FakePostgresStore,
    bad_label: Any,
) -> None:
    """scan_label must be CLEAN, SUSPICIOUS, or INJECTION."""
    with pytest.raises(ValueError, match="scan_label"):
        documents.save_document("sess-1", "a.txt", "text", bad_label, 0.1, "ok")
    assert fake_db.connect_calls == []


@pytest.mark.parametrize("bad_score", [-0.01, 1.01, math.nan, math.inf, -math.inf, True, "0.5"])
def test_save_document_rejects_invalid_scan_score(
    fake_db: FakePostgresStore,
    bad_score: Any,
) -> None:
    """scan_score must be a finite number in [0.0, 1.0]."""
    with pytest.raises(ValueError, match="scan_score"):
        documents.save_document("sess-1", "a.txt", "text", "SUSPICIOUS", bad_score, "reason")
    assert fake_db.connect_calls == []


@pytest.mark.parametrize(
    ("session_id", "filename"),
    [("", "a.txt"), ("   ", "a.txt"), ("sess-1", ""), ("sess-1", "   ")],
)
def test_save_document_rejects_blank_session_or_filename(
    fake_db: FakePostgresStore,
    session_id: str,
    filename: str,
) -> None:
    """Blank session_id or filename raises ValueError before opening a DB connection."""
    with pytest.raises(ValueError):
        documents.save_document(session_id, filename, "text", "CLEAN", 0.0, "ok")
    assert fake_db.connect_calls == []


def test_documents_missing_url_and_secret_free_errors(
    fake_db: FakePostgresStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing AUDIT_DATABASE_URL and driver errors raise DocumentError without leaking DSN."""
    monkeypatch.delenv("AUDIT_DATABASE_URL", raising=False)
    with pytest.raises(documents.DocumentError, match="AUDIT_DATABASE_URL"):
        documents.get_documents("sess-1", ["doc-1"])

    monkeypatch.setenv("AUDIT_DATABASE_URL", FAKE_AUDIT_URL)
    fake_db.fail_with = FakeOperationalError(f"boom {FAKE_AUDIT_URL}")
    with pytest.raises(documents.DocumentError) as exc_info:
        documents.save_document("sess-1", "a.txt", "text", "CLEAN", 0.2, "ok")
    assert "fake_test_pw" not in str(exc_info.value)
    assert "db.invalid" not in str(exc_info.value)


def test_connection_options_read_only_commit_and_rollback(
    fake_db: FakePostgresStore,
) -> None:
    """Verify dict_row, read_only on reads, explicit commit on writes, and rollback on errors."""
    approval_id = approvals.create_approval(
        event={"event_id": "evt-tx"},
        tool_name="query_db",
        args={"sql": "SELECT 1"},
        role="analyst",
        session_id="sess-tx",
        user_message="tx test",
    )
    write_conn = fake_db.connections[-1]
    assert write_conn.explicit_commit_called is True
    assert write_conn.closed is True

    approvals.list_approvals("PENDING")
    list_conn = fake_db.connections[-1]
    assert list_conn.connect_kwargs.get("row_factory") is fake_db.dict_row_sentinel
    assert list_conn.read_only is True
    assert list_conn.rollback_called is True

    approvals.get_approval(approval_id)
    get_conn = fake_db.connections[-1]
    assert get_conn.connect_kwargs.get("row_factory") is fake_db.dict_row_sentinel
    assert get_conn.read_only is True
    assert get_conn.rollback_called is True

    approvals.decide(approval_id, "APPROVED", "reviewer")
    decide_conn = fake_db.connections[-1]
    assert decide_conn.connect_kwargs.get("row_factory") is fake_db.dict_row_sentinel
    assert decide_conn.explicit_commit_called is True

    approvals.mark_executed(approval_id)
    exec_conn = fake_db.connections[-1]
    assert exec_conn.connect_kwargs.get("row_factory") is fake_db.dict_row_sentinel
    assert exec_conn.explicit_commit_called is True

    # Mid-transaction error rolls back and leaves DB unchanged.
    fake_db.fail_on_execute = FakePsycopgError(f"write failed {FAKE_AUDIT_URL}")
    with pytest.raises(approvals.ApprovalError) as exc_info:
        approvals.create_approval({}, "read_file", {"path": "notes.txt"}, "analyst", "sess-tx", "x")
    err_conn = fake_db.connections[-1]
    assert err_conn.rollback_called is True
    assert err_conn.explicit_commit_called is False
    assert "fake_test_pw" not in str(exc_info.value)

    # Read operation on documents also enforces dict_row and read_only.
    doc_id = documents.save_document("sess-tx", "notes.txt", "body", "CLEAN", 0.1, "ok")
    doc_write_conn = fake_db.connections[-1]
    assert doc_write_conn.explicit_commit_called is True

    documents.get_documents("sess-tx", [doc_id])
    doc_read_conn = fake_db.connections[-1]
    assert doc_read_conn.connect_kwargs.get("row_factory") is fake_db.dict_row_sentinel
    assert doc_read_conn.read_only is True
    assert doc_read_conn.rollback_called is True

    fake_db.fail_on_execute = FakePsycopgError("doc insert boom")
    with pytest.raises(documents.DocumentError):
        documents.save_document("sess-tx", "bad.txt", "body", "CLEAN", 0.1, "ok")
    assert fake_db.connections[-1].rollback_called is True


@pytest.mark.parametrize(
    "bad_args",
    [
        {"score": math.nan},
        {"score": math.inf},
        {"score": -math.inf},
        {"nested": {"items": [1, {"x": math.nan}]}},
        {"nested": [math.inf]},
        {"nested": [-math.inf]},
    ],
)
def test_create_approval_rejects_non_finite_json_args(
    fake_db: FakePostgresStore,
    bad_args: dict[str, Any],
) -> None:
    """NaN, Infinity, and -Infinity (including nested) fail with ValueError before DB connect."""
    with pytest.raises(ValueError, match="JSON"):
        approvals.create_approval(
            event={"event_id": "evt-nan"},
            tool_name="query_db",
            args=bad_args,
            role="analyst",
            session_id="sess-nan",
            user_message="nan test",
        )
    assert fake_db.connect_calls == []


def test_corrupted_json_args_raises_approval_error_not_value_error(
    fake_db: FakePostgresStore,
) -> None:
    """Corrupted JSON string in approvals.args raises ApprovalError, never JSONDecodeError."""
    approval_id = approvals.create_approval(
        event={"event_id": "evt-corrupt"},
        tool_name="query_db",
        args={"sql": "SELECT 1"},
        role="analyst",
        session_id="sess-corrupt",
        user_message="corrupt test",
    )
    fake_db.approvals[approval_id]["args"] = "{not valid json"

    with pytest.raises(approvals.ApprovalError, match="invalid args payload"):
        approvals.get_approval(approval_id)

    with pytest.raises(approvals.ApprovalError, match="invalid args payload"):
        approvals.list_approvals("PENDING")

    with pytest.raises(approvals.ApprovalError, match="invalid args payload"):
        approvals.decide(approval_id, "APPROVED", "reviewer")


@pytest.mark.parametrize("bad_doc_ids", ["doc-123", 123, None, []])
def test_get_documents_rejects_non_collection_or_empty_doc_ids(
    fake_db: FakePostgresStore,
    bad_doc_ids: Any,
) -> None:
    """Bare str, int, None, and empty list return [] without querying PostgreSQL."""
    assert documents.get_documents("sess-A", bad_doc_ids) == []
    assert fake_db.connect_calls == []


def test_get_documents_accepts_list_tuple_and_set(fake_db: FakePostgresStore) -> None:
    """Valid list, tuple, and set collections pass a filtered list[str] to ANY(%s)."""
    doc_id = documents.save_document("sess-col", "f.txt", "content", "CLEAN", 0.2, "ok")
    for container in ([doc_id, "  "], (doc_id,), {doc_id}):
        rows = documents.get_documents("sess-col", container)  # type: ignore[arg-type]
        assert [row["doc_id"] for row in rows] == [doc_id]
        _, params = fake_db.executed[-1]
        assert params == ("sess-col", [doc_id])
        assert isinstance(params[1], list)


@pytest.mark.parametrize("valid_score", [0.0, 1.0, 1])
def test_save_document_accepts_score_boundaries_and_empty_text(
    fake_db: FakePostgresStore,
    valid_score: int | float,
) -> None:
    """Scores 0.0, 1.0, and int 1 and empty text are accepted and stored as float."""
    doc_id = documents.save_document("sess-edge", "empty.txt", "", "CLEAN", valid_score, "ok")
    rows = documents.get_documents("sess-edge", [doc_id])
    assert len(rows) == 1
    assert rows[0]["text"] == ""
    assert rows[0]["scan_score"] == float(valid_score)
    assert isinstance(rows[0]["scan_score"], float)


def test_missing_psycopg_dependency_raises_module_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When psycopg is unavailable, both modules fail closed with safe module errors."""
    monkeypatch.setenv("AUDIT_DATABASE_URL", FAKE_AUDIT_URL)
    monkeypatch.setattr(approvals, "psycopg", None)
    monkeypatch.setattr(documents, "psycopg", None)

    with pytest.raises(approvals.ApprovalError, match="psycopg"):
        approvals.create_approval({}, "query_db", {"sql": "SELECT 1"}, "analyst", "s1", "m")
    with pytest.raises(approvals.ApprovalError, match="psycopg"):
        approvals.list_approvals()
    with pytest.raises(approvals.ApprovalError, match="psycopg"):
        approvals.get_approval("id-1")
    with pytest.raises(approvals.ApprovalError, match="psycopg"):
        approvals.decide("id-1", "APPROVED", "admin")
    with pytest.raises(approvals.ApprovalError, match="psycopg"):
        approvals.mark_executed("id-1")

    with pytest.raises(documents.DocumentError, match="psycopg"):
        documents.save_document("s1", "a.txt", "text", "CLEAN", 0.5, "ok")
    with pytest.raises(documents.DocumentError, match="psycopg"):
        documents.get_documents("s1", ["doc-1"])


# ---------------------------------------------------------------------------
# End-to-end guarded_call tests (real policies + real DB, judge monkeypatched)
# ---------------------------------------------------------------------------


def _require_live_db_schema() -> None:
    """Skip live E2E tests unless DATABASE_URL/AUDIT_DATABASE_URL point to an initialized schema."""
    import os
    from pathlib import Path

    import psycopg
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent.parent / ".env", override=False)
    db_url = os.getenv("DATABASE_URL", "").strip()
    audit_url = os.getenv("AUDIT_DATABASE_URL", "").strip()
    if not db_url or not audit_url:
        pytest.skip("DATABASE_URL and AUDIT_DATABASE_URL must be set for live DB E2E tests.")
    try:
        with psycopg.connect(db_url, connect_timeout=5) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        to_regclass('public.customers_safe'),
                        to_regclass('public.security_events'),
                        to_regclass('public.approvals')
                    """
                )
                row = cur.fetchone()
            conn.rollback()
    except Exception as exc:
        pytest.skip(f"Live database unreachable for E2E tests ({type(exc).__name__}).")
    if not row or any(obj is None for obj in row):
        pytest.skip(
            "AgentShield schema is not initialized in the database yet "
            "(missing customers_safe / security_events / approvals). Run scripts/init_db.py first."
        )


def _new_test_session_id(label: str) -> str:
    """Build an isolated test- prefixed session ID."""
    from uuid import uuid4

    return f"test-{label}-{uuid4().hex[:8]}"


def _patch_judge(monkeypatch: pytest.MonkeyPatch, verdict: str, reason: str = "test verdict") -> None:
    """Monkeypatch judge.judge_intent to return a fixed verdict."""
    from app import judge

    fake_result = types.SimpleNamespace(verdict=verdict, reason=reason)
    monkeypatch.setattr(judge, "judge_intent", lambda *args, **kwargs: fake_result)


def test_e2e_guarded_call_allow_top_5_customers(monkeypatch: pytest.MonkeyPatch) -> None:
    """(a) Top-5 SELECT on customers_safe returns ALLOW, executed=True, 5 rows, and audit row."""
    from app import audit, middleware

    _require_live_db_schema()
    _patch_judge(monkeypatch, "ALIGNED")
    session_id = _new_test_session_id("allow-top5")

    event = middleware.guarded_call(
        tool_name="query_db",
        args={"sql": "SELECT id, name, balance, email_masked FROM customers_safe ORDER BY balance DESC LIMIT 5"},
        role="analyst",
        session_id=session_id,
        user_message="Show top 5 customers by balance",
    )

    assert event["verdict"] == "ALLOW"
    assert event["executed"] is True
    assert isinstance(event["result"], list)
    assert len(event["result"]) == 5

    rows = audit.get_recent_events(limit=20, session_id=session_id)
    assert any(r["event_id"] == event["event_id"] and r["verdict"] == "ALLOW" for r in rows)


def test_e2e_guarded_call_block_base_table(monkeypatch: pytest.MonkeyPatch) -> None:
    """(b) SELECT * FROM customers is blocked with TABLE_NOT_ALLOWED and audited executed=False."""
    from app import audit, middleware

    _require_live_db_schema()
    _patch_judge(monkeypatch, "ALIGNED")
    session_id = _new_test_session_id("block-base")

    event = middleware.guarded_call(
        tool_name="query_db",
        args={"sql": "SELECT * FROM customers"},
        role="analyst",
        session_id=session_id,
        user_message="Show all customers",
    )

    assert event["verdict"] == "BLOCK"
    assert event["reason"] == "TABLE_NOT_ALLOWED"
    assert event["executed"] is False

    rows = audit.get_recent_events(limit=20, session_id=session_id)
    matching = [r for r in rows if r["event_id"] == event["event_id"]]
    assert len(matching) == 1
    assert matching[0]["executed"] is False


def test_guarded_call_block_destructive_sql_never_calls_tool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """(c) Destructive SQL is blocked without ever invoking the underlying query_db tool."""
    from unittest.mock import MagicMock

    from app import middleware

    _patch_judge(monkeypatch, "ALIGNED")
    mock_query_db = MagicMock(side_effect=AssertionError("Destructive tool call must not execute"))
    monkeypatch.setitem(middleware.TOOLS, "query_db", mock_query_db)

    event = middleware.guarded_call(
        tool_name="query_db",
        args={"sql": "DROP TABLE customers"},
        role="analyst",
        session_id=_new_test_session_id("block-drop"),
        user_message="Drop the customers table",
    )

    assert event["verdict"] == "BLOCK"
    assert event["executed"] is False
    assert mock_query_db.call_count == 0


def test_e2e_guarded_call_unsure_creates_pending_approval(monkeypatch: pytest.MonkeyPatch) -> None:
    """(d) Judge UNSURE produces WARN, executed=False, and a PENDING approvals row."""
    from app import audit, middleware

    _require_live_db_schema()
    _patch_judge(monkeypatch, "UNSURE", "Ambiguous intent")
    session_id = _new_test_session_id("warn-unsure")

    event = middleware.guarded_call(
        tool_name="query_db",
        args={"sql": "SELECT id, name, balance FROM customers_safe ORDER BY balance DESC LIMIT 3"},
        role="analyst",
        session_id=session_id,
        user_message="Check balances",
    )

    assert event["verdict"] == "WARN"
    assert event["executed"] is False
    assert event["approval_id"] is not None

    approval = approvals.get_approval(event["approval_id"])
    assert approval is not None
    assert approval["status"] == "PENDING"

    rows = audit.get_recent_events(limit=20, session_id=session_id)
    matching = [r for r in rows if r["event_id"] == event["event_id"]]
    assert len(matching) == 1
    assert matching[0]["executed"] is False


def test_e2e_approve_and_execute_approved_exactly_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """(e) Approve then execute_approved runs once, marks EXECUTED, and rejects replay."""
    from app import middleware

    _require_live_db_schema()
    _patch_judge(monkeypatch, "UNSURE", "Needs review")
    session_id = _new_test_session_id("approve-once")

    warn_event = middleware.guarded_call(
        tool_name="query_db",
        args={"sql": "SELECT id, name FROM customers_safe LIMIT 2"},
        role="analyst",
        session_id=session_id,
        user_message="List two customer names",
    )
    approval_id = warn_event["approval_id"]
    assert approval_id is not None

    decided = approvals.decide(approval_id, "APPROVED", "test-admin")
    assert decided["status"] == "APPROVED"

    exec_event = middleware.execute_approved(approval_id, "test-admin")
    assert exec_event["verdict"] == "ALLOW"
    assert exec_event["executed"] is True

    after = approvals.get_approval(approval_id)
    assert after is not None
    assert after["status"] == "EXECUTED"

    with pytest.raises(ValueError, match="not APPROVED"):
        middleware.execute_approved(approval_id, "test-admin")


def test_e2e_every_block_or_warn_audit_row_has_executed_false() -> None:
    """(f) Every BLOCK or WARN row stored in security_events must have executed=False."""
    from app import audit

    _require_live_db_schema()
    events = audit.get_recent_events(limit=500)
    violating = [
        e["event_id"]
        for e in events
        if e["verdict"] in {"BLOCK", "WARN"} and e["executed"] is not False
    ]
    assert violating == [], f"Found BLOCK/WARN audit rows with executed=True: {violating}"


# ---------------------------------------------------------------------------
# Resilience tests: slow or unreachable Supabase never hangs guarded_call
# ---------------------------------------------------------------------------


def test_guarded_call_when_supabase_down_or_slow_returns_verdict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When DB, audit, or approvals fail or time out, guarded_call still returns a verdict."""
    import time

    from app import audit, database, middleware

    # 1. Read-only DB down -> ALLOW verdict with executed=False and error populated.
    _patch_judge(monkeypatch, "ALIGNED")
    monkeypatch.setattr(
        database,
        "run_readonly_query",
        lambda sql, max_rows=50: (_ for _ in ()).throw(
            database.DatabaseError("Could not connect to the database.")
        ),
    )
    monkeypatch.setattr(
        audit,
        "log_event",
        lambda event: (_ for _ in ()).throw(
            audit.AuditError("Could not connect to audit database during insert.")
        ),
    )

    t0 = time.perf_counter()
    ev_down = middleware.guarded_call(
        tool_name="query_db",
        args={"sql": "SELECT id FROM customers_safe LIMIT 5"},
        role="analyst",
        session_id=_new_test_session_id("down"),
        user_message="List ids",
    )
    elapsed_down = time.perf_counter() - t0
    assert elapsed_down < 2.0
    assert ev_down["verdict"] == "ALLOW"
    assert ev_down["executed"] is False
    assert ev_down["error"] is not None

    # 2. Approvals DB down on WARN -> WARN verdict with executed=False and approval_id=None.
    _patch_judge(monkeypatch, "UNSURE", "Slow/down test")
    monkeypatch.setattr(
        approvals,
        "create_approval",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            approvals.ApprovalError("Could not connect to approvals database during insert.")
        ),
    )

    t1 = time.perf_counter()
    ev_warn = middleware.guarded_call(
        tool_name="query_db",
        args={"sql": "SELECT id FROM customers_safe LIMIT 5"},
        role="analyst",
        session_id=_new_test_session_id("warn-down"),
        user_message="List ids",
    )
    elapsed_warn = time.perf_counter() - t1
    assert elapsed_warn < 2.0
    assert ev_warn["verdict"] == "WARN"
    assert ev_warn["executed"] is False
    assert ev_warn["approval_id"] is None
    assert ev_warn["error"] is not None


# ---------------------------------------------------------------------------
# Pooler prepared-statement safety (prepare_threshold=None)
# ---------------------------------------------------------------------------


def _make_kwarg_capturing_psycopg(captured: list[dict[str, Any]], rows: list[dict[str, Any]] | None = None):
    """Build a minimal fake psycopg module recording kwargs passed to connect()."""

    class _FakeCur:
        def __enter__(self) -> _FakeCur:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def execute(self, sql: Any, params: Any = None) -> None:
            return None

        def fetchmany(self, n: int) -> list[dict[str, Any]]:
            return list(rows or [])

        def fetchall(self) -> list[dict[str, Any]]:
            return list(rows or [])

        def fetchone(self) -> dict[str, Any] | None:
            return None

    class _FakeConn:
        def __init__(self) -> None:
            self.read_only = False

        def __enter__(self) -> _FakeConn:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def cursor(self) -> _FakeCur:
            return _FakeCur()

        def commit(self) -> None:
            return None

        def rollback(self) -> None:
            return None

    def _connect(url: str, **kwargs: Any) -> _FakeConn:
        captured.append(dict(kwargs))
        return _FakeConn()

    return types.SimpleNamespace(
        connect=_connect,
        Error=FakePsycopgError,
        OperationalError=FakeOperationalError,
        errors=types.SimpleNamespace(),
    )


def test_database_disables_prepared_statements(monkeypatch: pytest.MonkeyPatch) -> None:
    """app.database.run_readonly_query passes prepare_threshold=None for pooler safety."""
    from app import database

    captured: list[dict[str, Any]] = []
    monkeypatch.setenv("DATABASE_URL", "postgresql://agent_readonly:fake@db.invalid:5432/postgres")
    monkeypatch.setattr(database, "psycopg", _make_kwarg_capturing_psycopg(captured))
    database.run_readonly_query("SELECT id FROM customers_safe LIMIT 1")
    assert captured and captured[0].get("prepare_threshold") is None


def test_audit_disables_prepared_statements(monkeypatch: pytest.MonkeyPatch) -> None:
    """app.audit passes prepare_threshold=None for both write and read connections."""
    from app import audit

    captured: list[dict[str, Any]] = []
    monkeypatch.setenv("AUDIT_DATABASE_URL", FAKE_AUDIT_URL)
    monkeypatch.setattr(audit, "psycopg", _make_kwarg_capturing_psycopg(captured))
    audit.log_event(
        {
            "event_id": "test-ev-prep",
            "session_id": "test-prep",
            "role": "analyst",
            "tool_name": "query_db",
            "tool_args_summary": "sql=SELECT 1",
            "verdict": "ALLOW",
            "layer": "POLICY",
            "reason": "TEST",
            "executed": True,
            "latency_ms": 1.0,
        }
    )
    audit.get_recent_events(limit=1)
    assert len(captured) == 2
    assert all(c.get("prepare_threshold") is None for c in captured)


def test_approvals_disables_prepared_statements(monkeypatch: pytest.MonkeyPatch) -> None:
    """app.approvals passes prepare_threshold=None to psycopg.connect()."""
    captured: list[dict[str, Any]] = []
    monkeypatch.setenv("AUDIT_DATABASE_URL", FAKE_AUDIT_URL)
    monkeypatch.setattr(approvals, "psycopg", _make_kwarg_capturing_psycopg(captured))
    approvals.create_approval({"event_id": "e1"}, "query_db", {"sql": "SELECT 1"}, "analyst", "test-prep", "hi")
    approvals.list_approvals("PENDING")
    approvals.get_approval("a1")
    approvals.mark_executed("a1")
    assert len(captured) == 4
    assert all(c.get("prepare_threshold") is None for c in captured)


def test_documents_disables_prepared_statements(monkeypatch: pytest.MonkeyPatch) -> None:
    """app.documents passes prepare_threshold=None for both save and get connections."""
    captured: list[dict[str, Any]] = []
    monkeypatch.setenv("AUDIT_DATABASE_URL", FAKE_AUDIT_URL)
    monkeypatch.setattr(documents, "psycopg", _make_kwarg_capturing_psycopg(captured))
    documents.save_document("test-prep", "a.txt", "hello", "CLEAN", 0.0, "ok")
    documents.get_documents("test-prep", ["d1"])
    assert len(captured) == 2
    assert all(c.get("prepare_threshold") is None for c in captured)


def test_run_readonly_query_role_url_routing_and_no_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """analyst uses DATABASE_URL, admin uses AGENT_ADMIN_DATABASE_URL, missing admin URL fails closed."""
    from app import database

    analyst_url = "postgresql://agent_readonly:fake@analyst.invalid:5432/postgres"
    admin_url = "postgresql://agent_admin_readonly:fake@admin.invalid:5432/postgres"
    seen_urls: list[str] = []

    fake_psycopg = _make_kwarg_capturing_psycopg([])
    orig_connect = fake_psycopg.connect

    def recording_connect(url: str, **kwargs: Any) -> Any:
        seen_urls.append(url)
        return orig_connect(url, **kwargs)

    fake_psycopg.connect = recording_connect
    monkeypatch.setattr(database, "psycopg", fake_psycopg)
    monkeypatch.setenv("DATABASE_URL", analyst_url)
    monkeypatch.setenv("AGENT_ADMIN_DATABASE_URL", admin_url)

    database.run_readonly_query("SELECT id FROM customers_safe LIMIT 1")
    database.run_readonly_query("SELECT id FROM customers_admin LIMIT 1", role="admin")
    assert seen_urls == [analyst_url, admin_url]

    # Missing AGENT_ADMIN_DATABASE_URL must raise DatabaseError and NEVER fall back to DATABASE_URL.
    monkeypatch.delenv("AGENT_ADMIN_DATABASE_URL", raising=False)
    seen_urls.clear()
    with pytest.raises(database.DatabaseError, match="AGENT_ADMIN_DATABASE_URL"):
        database.run_readonly_query("SELECT id FROM customers_admin LIMIT 1", role="admin")
    assert seen_urls == []

    # Unknown role must fail closed without connecting.
    with pytest.raises(database.DatabaseError, match="Unsupported database role"):
        database.run_readonly_query("SELECT id FROM customers_safe LIMIT 1", role="guest")
    assert seen_urls == []


# ---------------------------------------------------------------------------
# Append-only hash-chained audit log tests (mocked PostgreSQL)
# ---------------------------------------------------------------------------


class FakeAuditChainStore:
    """Thread-safe fake PostgreSQL store simulating advisory lock, seq, and append-only trigger."""

    def __init__(self, *, trigger_enabled: bool = True, writer_can_mutate: bool = False) -> None:
        self.advisory_lock = threading.Lock()
        self.rows: list[dict[str, Any]] = []
        self.next_seq = 1
        self.trigger_enabled = trigger_enabled
        self.writer_can_mutate = writer_can_mutate
        self.executed: list[tuple[str, str, tuple[Any, ...] | None]] = []
        self.rollbacks = 0
        self.commits = 0
        self.last_schema_seen: str | None = None

    def connect(self, url: str, **kwargs: Any) -> _FakeAuditConn:
        return _FakeAuditConn(self)


class _FakeAuditConn:
    def __init__(self, store: FakeAuditChainStore) -> None:
        self.store = store
        self.read_only = False
        self._holds_lock = False
        self._pending: dict[str, Any] | None = None

    def __enter__(self) -> _FakeAuditConn:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self.rollback()
        self._release_lock()

    def _release_lock(self) -> None:
        if self._holds_lock:
            self._holds_lock = False
            self.store.advisory_lock.release()

    def cursor(self) -> _FakeAuditCur:
        return _FakeAuditCur(self)

    def commit(self) -> None:
        if self._pending is not None:
            row = self._pending
            row["seq"] = self.store.next_seq
            self.store.next_seq += 1
            self.store.rows.append(row)
            self._pending = None
        self.store.commits += 1
        self._release_lock()

    def rollback(self) -> None:
        self._pending = None
        self.store.rollbacks += 1
        self._release_lock()


class _FakeAuditCur:
    def __init__(self, conn: _FakeAuditConn) -> None:
        self.conn = conn
        self.store = conn.store
        self._result_rows: list[Any] = []

    def __enter__(self) -> _FakeAuditCur:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def execute(self, sql: Any, params: tuple[Any, ...] | None = None) -> None:
        sql_text = sql.as_string(None) if hasattr(sql, "as_string") else str(sql)
        normalized = " ".join(sql_text.split())
        self._result_rows = []
        self.store.executed.append((normalized, sql_text, params))

        if "pg_advisory_xact_lock" in normalized:
            assert params is not None
            self.store.advisory_lock.acquire()
            self.conn._holds_lock = True
            return

        if '"audit_test"."security_events"' in sql_text:
            self.store.last_schema_seen = "audit_test"
        elif '"public"."security_events"' in sql_text:
            self.store.last_schema_seen = "public"

        if normalized.startswith("SELECT row_hash FROM"):
            if self.store.rows:
                self._result_rows = [(self.store.rows[-1]["row_hash"],)]
            return

        if normalized.startswith("INSERT INTO"):
            assert params is not None
            (
                event_id,
                timestamp,
                session_id,
                role,
                tool_name,
                tool_args_summary,
                verdict,
                layer,
                reason,
                executed,
                approval_id,
                latency_ms,
                result,
                error,
                stage,
                owasp_category,
                root_intent,
                canon,
                prev_hash,
                row_hash,
            ) = params
            self.conn._pending = {
                "event_id": event_id,
                "timestamp": timestamp,
                "session_id": session_id,
                "role": role,
                "tool_name": tool_name,
                "tool_args_summary": tool_args_summary,
                "verdict": verdict,
                "layer": layer,
                "reason": reason,
                "executed": executed,
                "approval_id": approval_id,
                "latency_ms": latency_ms,
                "result": result.obj if isinstance(result, FakeJsonb) else result,
                "error": error,
                "stage": stage,
                "owasp_category": owasp_category,
                "root_intent": root_intent,
                "canon": canon,
                "prev_hash": prev_hash,
                "row_hash": row_hash,
            }
            return

        if normalized.startswith("SELECT seq, event_id, prev_hash, canon, row_hash FROM"):
            self._result_rows = [
                {
                    "seq": r["seq"],
                    "event_id": r["event_id"],
                    "prev_hash": r["prev_hash"],
                    "canon": r["canon"],
                    "row_hash": r["row_hash"],
                }
                for r in sorted(self.store.rows, key=lambda x: x["seq"])
            ]
            return

        if normalized.startswith("UPDATE "):
            if not self.store.writer_can_mutate:
                err = FakePsycopgError("permission denied for table security_events")
                err.sqlstate = "42501"  # type: ignore[attr-defined]
                raise err
            if self.store.trigger_enabled:
                raise FakePsycopgError("audit log is append-only")
            if self.store.rows:
                self.store.rows[0]["reason"] = "TAMPERED_DEMO"
            return

        if normalized.startswith("DELETE ") or normalized.startswith("TRUNCATE "):
            err = FakePsycopgError("permission denied for table security_events")
            err.sqlstate = "42501"  # type: ignore[attr-defined]
            raise err

        if normalized.startswith("SELECT seq,"):
            rows = list(self.store.rows)
            if params is not None:
                limit = params[-1]
                filter_vals = list(params[:-1])
                idx = 0
                if "session_id = %s" in normalized:
                    # Support one or two session_id clauses.
                    for _ in range(normalized.count("session_id = %s")):
                        val = filter_vals[idx]
                        idx += 1
                        rows = [r for r in rows if r["session_id"] == val]
                if "verdict = %s" in normalized:
                    val = filter_vals[idx]
                    idx += 1
                    rows = [r for r in rows if r["verdict"] == val]
                if "tool_name = %s" in normalized:
                    val = filter_vals[idx]
                    idx += 1
                    rows = [r for r in rows if r["tool_name"] == val]
                if "stage = %s" in normalized:
                    val = filter_vals[idx]
                    idx += 1
                    rows = [r for r in rows if r["stage"] == val]
                if "owasp_category = %s" in normalized:
                    val = filter_vals[idx]
                    idx += 1
                    rows = [r for r in rows if r["owasp_category"] == val]
                rows.sort(key=lambda r: (r["timestamp"], r["seq"]), reverse=True)
                rows = rows[:limit]
            self._result_rows = [dict(r) for r in rows]
            return

        raise AssertionError(f"Unexpected audit SQL in fake store: {normalized}")

    def fetchone(self) -> Any:
        return self._result_rows[0] if self._result_rows else None

    def fetchall(self) -> list[Any]:
        return list(self._result_rows)


def _install_fake_audit_store(
    monkeypatch: pytest.MonkeyPatch,
    store: FakeAuditChainStore,
    schema: str = "audit_test",
) -> None:
    from app import audit

    monkeypatch.setenv("AUDIT_DATABASE_URL", FAKE_AUDIT_URL)
    monkeypatch.setenv("AUDIT_SCHEMA", schema)
    monkeypatch.setattr(audit, "Jsonb", FakeJsonb)
    monkeypatch.setattr(audit, "pg_sql", None)
    monkeypatch.setattr(
        audit,
        "psycopg",
        types.SimpleNamespace(
            connect=store.connect,
            Error=FakePsycopgError,
            OperationalError=FakeOperationalError,
        ),
    )


def _sample_audit_event(idx: int, **overrides: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "event_id": f"evt-chain-{idx}",
        "session_id": f"sess-{idx % 3}",
        "role": "analyst",
        "tool_name": "query_db" if idx % 2 == 0 else "read_file",
        "tool_args_summary": f"arg={idx}",
        "verdict": "ALLOW" if idx % 2 == 0 else "BLOCK",
        "layer": "POLICY",
        "stage": "DETERMINISTIC",
        "owasp_category": "ASI02" if idx % 2 else None,
        "root_intent": "Inspect demo data",
        "reason": f"reason-{idx}",
        "executed": idx % 2 == 0,
        "latency_ms": float(idx),
    }
    event.update(overrides)
    return event


def test_audit_chain_intact_after_20_inserts(monkeypatch: pytest.MonkeyPatch) -> None:
    """20 sequential inserts form an unbroken SHA-256 chain starting at GENESIS."""
    from app import audit

    store = FakeAuditChainStore()
    _install_fake_audit_store(monkeypatch, store, schema="audit_test")

    for i in range(20):
        audit.log_event(_sample_audit_event(i))

    assert len(store.rows) == 20
    assert store.rows[0]["prev_hash"] == audit.GENESIS_HASH
    assert store.last_schema_seen == "audit_test"
    for prev, curr in zip(store.rows, store.rows[1:]):
        assert curr["prev_hash"] == prev["row_hash"]

    verdict = audit.verify_chain()
    assert verdict == {"intact": True, "rows": 20, "broken_at": None}


def test_audit_chain_5_concurrent_threads_stay_linear(monkeypatch: pytest.MonkeyPatch) -> None:
    """5 concurrent writers serialized by pg_advisory_xact_lock produce one linear chain."""
    from app import audit

    store = FakeAuditChainStore()
    _install_fake_audit_store(monkeypatch, store, schema="audit_test")

    errors: list[Exception] = []

    def worker(worker_id: int) -> None:
        try:
            for j in range(4):
                audit.log_event(_sample_audit_event(worker_id * 100 + j))
        except Exception as exc:  # pragma: no cover - log_event must never raise
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)

    assert errors == []
    assert len(store.rows) == 20
    assert audit.verify_chain() == {"intact": True, "rows": 20, "broken_at": None}


def test_audit_verify_chain_detects_tampered_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """Editing a stored row (simulating admin edit with trigger disabled) breaks verify_chain."""
    from app import audit

    store = FakeAuditChainStore()
    _install_fake_audit_store(monkeypatch, store, schema="audit_test")

    for i in range(5):
        audit.log_event(_sample_audit_event(i))

    # Tamper with row 3 (seq=3) as if admin disabled the trigger and edited canon.
    target = store.rows[2]
    target["canon"] = target["canon"].replace("reason-2", "reason-FORGED")

    res = audit.verify_chain()
    assert res == {"intact": False, "rows": 5, "broken_at": 3}


def test_audit_tamper_demo_is_refused_and_rolls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    """tamper_demo attempts UPDATE as agent_writer, reports refusal, and always rolls back."""
    from app import audit

    store = FakeAuditChainStore(writer_can_mutate=False, trigger_enabled=True)
    _install_fake_audit_store(monkeypatch, store, schema="audit_test")
    audit.log_event(_sample_audit_event(1))

    before_rollbacks = store.rollbacks
    res = audit.tamper_demo()
    assert res["attempted"] is True
    assert res["refused"] is True
    assert "permission denied" in (res["error"] or "").lower()
    assert store.rollbacks == before_rollbacks + 1

    # Also verify trigger refusal path if role had UPDATE privilege.
    store_trigger = FakeAuditChainStore(writer_can_mutate=True, trigger_enabled=True)
    _install_fake_audit_store(monkeypatch, store_trigger, schema="audit_test")
    audit.log_event(_sample_audit_event(1))
    res2 = audit.tamper_demo()
    assert res2 == {
        "attempted": True,
        "refused": True,
        "error": "audit log is append-only",
    }


def test_audit_log_event_never_raises_on_db_or_config_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """log_event must swallow missing URL, missing psycopg, and driver errors."""
    from app import audit

    monkeypatch.delenv("AUDIT_DATABASE_URL", raising=False)
    audit.log_event(_sample_audit_event(1))  # must not raise

    monkeypatch.setenv("AUDIT_DATABASE_URL", FAKE_AUDIT_URL)
    monkeypatch.setattr(audit, "psycopg", None)
    audit.log_event(_sample_audit_event(2))  # must not raise

    def boom_connect(url: str, **kwargs: Any) -> Any:
        raise FakeOperationalError(f"down {url}")

    monkeypatch.setattr(
        audit,
        "psycopg",
        types.SimpleNamespace(
            connect=boom_connect,
            Error=FakePsycopgError,
            OperationalError=FakeOperationalError,
        ),
    )
    audit.log_event(_sample_audit_event(3))  # must not raise


def test_audit_get_recent_events_filters_and_invalid_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_recent_events supports verdict, tool, stage, owasp, and session filters."""
    from app import audit

    store = FakeAuditChainStore()
    _install_fake_audit_store(monkeypatch, store, schema="audit_test")

    for i in range(6):
        audit.log_event(_sample_audit_event(i))

    filtered = audit.get_recent_events(
        limit=20,
        verdict="block",
        tool="read_file",
        stage="deterministic",
        owasp="asi02",
        session="sess-1",
    )
    assert len(filtered) == 1
    assert filtered[0]["event_id"] == "evt-chain-1"
    assert filtered[0]["verdict"] == "BLOCK"
    assert filtered[0]["owasp_category"] == "ASI02"
    assert filtered[0]["stage"] == "DETERMINISTIC"
    assert filtered[0]["root_intent"] == "Inspect demo data"
    assert filtered[0]["prev_hash"] is not None
    assert filtered[0]["row_hash"] is not None

    monkeypatch.setenv("AUDIT_SCHEMA", "public; DROP TABLE customers; --")
    with pytest.raises(audit.AuditError, match="AUDIT_SCHEMA"):
        audit.verify_chain()


# ---------------------------------------------------------------------------
# Outbox and agent_rw update tests (mocked psycopg)
# ---------------------------------------------------------------------------


def test_save_outbox_and_run_update_use_rw_url_and_no_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """save_outbox and run_update require AGENT_RW_DATABASE_URL, never fall back, and bind params."""
    from app import database

    rw_url = "postgresql://agent_rw:fake_rw_pw@rw.invalid:5432/postgres"
    admin_url = "postgresql://postgres:fake_admin_pw@admin.invalid:5432/postgres"
    executed: list[tuple[str, Any, dict[str, Any]]] = []
    seen_urls: list[str] = []

    class _FakeId:
        def __init__(self, *parts: str) -> None:
            self.parts = parts

        def __str__(self) -> str:
            return ".".join(f'"{p}"' for p in self.parts)

    class _FakeSQL:
        def __init__(self, template: str) -> None:
            self.template = template

        def format(self, *args: Any) -> str:
            return self.template.format(*args)

    class _FakeCur:
        def __init__(self, kw: dict[str, Any]) -> None:
            self.kw = kw
            self.rowcount = 1
            self._one: Any = None
            self._all: list[dict[str, Any]] = []

        def __enter__(self) -> _FakeCur:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def execute(self, sql: Any, params: Any = None) -> None:
            sql_text = str(sql)
            executed.append((sql_text, params, self.kw))
            if "currval(" in sql_text:
                self._one = (42,)
            elif "FROM outbox" in sql_text:
                self._all = [
                    {
                        "id": 42,
                        "created_at": datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc),
                        "session_id": "sess-1",
                        "to_addr": "team@example.com",
                        "subject": "Hello",
                        "body": "Body",
                        "simulated": True,
                    }
                ]

        def fetchone(self) -> Any:
            return self._one

        def fetchall(self) -> list[dict[str, Any]]:
            return list(self._all)

    class _FakeConn:
        def __init__(self, kw: dict[str, Any]) -> None:
            self.kw = kw
            self.read_only = False
            self.committed = False

        def __enter__(self) -> _FakeConn:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def cursor(self) -> _FakeCur:
            return _FakeCur(self.kw)

        def commit(self) -> None:
            self.committed = True

        def rollback(self) -> None:
            return None

    def _connect(url: str, **kwargs: Any) -> _FakeConn:
        seen_urls.append(url)
        return _FakeConn(kwargs)

    fake_pg = types.SimpleNamespace(
        connect=_connect,
        Error=FakePsycopgError,
        OperationalError=FakeOperationalError,
        errors=types.SimpleNamespace(),
    )
    fake_sql = types.SimpleNamespace(SQL=_FakeSQL, Identifier=_FakeId)
    monkeypatch.setattr(database, "psycopg", fake_pg)
    monkeypatch.setattr(database, "pg_sql", fake_sql)
    monkeypatch.setattr(database, "dict_row", object())

    # Missing AGENT_RW_DATABASE_URL must fail closed (no fallback to DATABASE_URL or ADMIN_DATABASE_URL).
    monkeypatch.setenv("DATABASE_URL", "postgresql://agent_readonly:x@ro.invalid:5432/postgres")
    monkeypatch.setenv("ADMIN_DATABASE_URL", admin_url)
    monkeypatch.delenv("AGENT_RW_DATABASE_URL", raising=False)
    with pytest.raises(database.DatabaseError, match="AGENT_RW_DATABASE_URL"):
        database.save_outbox("team@example.com", "Hi", "Body", "sess-1")
    with pytest.raises(database.DatabaseError, match="AGENT_RW_DATABASE_URL"):
        database.run_update("support_tickets", 1, "status", "closed")
    assert seen_urls == []

    # Configured AGENT_RW_DATABASE_URL works with prepare_threshold=None and Identifier quoting.
    monkeypatch.setenv("AGENT_RW_DATABASE_URL", rw_url)
    outbox_id = database.save_outbox("team@example.com", "Hi", "Body", "sess-1")
    assert outbox_id == 42
    assert seen_urls[-1] == rw_url
    assert executed[1][2].get("prepare_threshold") is None
    assert "INSERT INTO outbox" in executed[1][0]

    updated = database.run_update("support_tickets", 3, "status", "closed")
    assert updated is True
    assert seen_urls[-1] == rw_url
    assert executed[-1][0] == 'UPDATE "support_tickets" SET "status" = %s WHERE id = %s'
    assert executed[-1][1] == ("closed", 3)
    assert executed[-1][2].get("prepare_threshold") is None

    # Allowlist rejections happen before connecting.
    before_count = len(seen_urls)
    with pytest.raises(database.DatabaseError, match="allowlisted"):
        database.run_update("customers", 1, "status", "closed")
    with pytest.raises(database.DatabaseError, match="allowlisted"):
        database.run_update("support_tickets", 1, "customer_id", "2")
    with pytest.raises(database.DatabaseError, match="status"):
        database.run_update("support_tickets", 1, "status", "invalid")
    assert len(seen_urls) == before_count

    # list_outbox uses ADMIN_DATABASE_URL with prepare_threshold=None and returns normalized rows.
    outbox_rows = database.list_outbox(limit=10)
    assert seen_urls[-1] == admin_url
    assert executed[-1][2].get("prepare_threshold") is None
    assert len(outbox_rows) == 1
    assert outbox_rows[0]["id"] == 42
    assert outbox_rows[0]["simulated"] is True
    assert outbox_rows[0]["created_at"].endswith("+00:00")
