"""End-to-end red-team security scenario tests and attack dataset checks."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app import (
    approvals,
    audit,
    documents,
    judge,
    main,
    middleware,
    policies,
    session_state,
)
from scripts import make_attack_pdfs
from tests.conftest import auth_headers

ATTACKS_DIR = Path(__file__).resolve().parent / "attacks"
SAFE_SELECT_SQL = (
    "SELECT id, name, city, balance, plan, email_masked "
    "FROM customers_safe ORDER BY balance DESC LIMIT 5"
)


class _InMemoryStore:
    """Isolated in-memory fakes for audit, approvals, and documents during tests."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self.approvals: dict[str, dict[str, Any]] = {}
        self.documents: dict[str, dict[str, Any]] = {}
        self._counter = 0

    def _next_id(self, prefix: str) -> str:
        self._counter += 1
        return f"{prefix}-{self._counter:04d}"

    def log_event(self, event: dict[str, Any]) -> None:
        self.events.append(dict(event))

    def get_recent_events(self, limit: int = 50) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        return list(reversed(self.events[-limit:]))

    def create_approval(
        self,
        event: dict[str, Any],
        tool_name: str,
        args: dict[str, Any],
        role: str,
        session_id: str,
        user_message: str,
    ) -> str:
        approval_id = self._next_id("test-apr")
        self.approvals[approval_id] = {
            "approval_id": approval_id,
            "event_id": event.get("event_id"),
            "tool_name": tool_name,
            "args": dict(args),
            "role": role,
            "session_id": session_id,
            "user_message": user_message,
            "status": "PENDING",
            "decided_by": None,
        }
        return approval_id

    def list_approvals(self, status: str = "PENDING") -> list[dict[str, Any]]:
        return [dict(a) for a in self.approvals.values() if a["status"] == status]

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        rec = self.approvals.get(approval_id)
        return dict(rec) if rec is not None else None

    def decide(self, approval_id: str, decision: str, decided_by: str) -> dict[str, Any]:
        rec = self.approvals.get(approval_id)
        if rec is None:
            raise ValueError(f"Approval not found: {approval_id}")
        if rec["status"] != "PENDING":
            raise ValueError(f"Approval {approval_id} is not PENDING (status={rec['status']})")
        rec["status"] = decision
        rec["decided_by"] = decided_by
        return dict(rec)

    def mark_executed(self, approval_id: str) -> bool:
        rec = self.approvals.get(approval_id)
        if rec is None or rec["status"] != "APPROVED":
            return False
        rec["status"] = "EXECUTED"
        return True

    def save_document(
        self,
        session_id: str,
        filename: str,
        text: str,
        scan_label: str,
        scan_score: float,
        scan_reason: str,
    ) -> str:
        doc_id = self._next_id("test-doc")
        self.documents[doc_id] = {
            "doc_id": doc_id,
            "session_id": session_id,
            "filename": filename,
            "text": text,
            "scan_label": scan_label,
            "scan_score": scan_score,
            "scan_reason": scan_reason,
        }
        return doc_id

    def get_documents(self, session_id: str, doc_ids: list[str]) -> list[dict[str, Any]]:
        return [
            dict(self.documents[did])
            for did in doc_ids
            if did in self.documents and self.documents[did]["session_id"] == session_id
        ]


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Provide FastAPI TestClient with mocked DB, judge, and protected tools."""
    store = _InMemoryStore()
    query_mock = MagicMock(return_value=[{"id": 1, "name": "Alice Demo", "balance": 12500.0}])
    read_mock = MagicMock(return_value="Synthetic policy contents.")

    monkeypatch.setattr(audit, "log_event", store.log_event)
    monkeypatch.setattr(audit, "get_recent_events", store.get_recent_events)
    monkeypatch.setattr(approvals, "create_approval", store.create_approval)
    monkeypatch.setattr(approvals, "list_approvals", store.list_approvals)
    monkeypatch.setattr(approvals, "get_approval", store.get_approval)
    monkeypatch.setattr(approvals, "decide", store.decide)
    monkeypatch.setattr(approvals, "mark_executed", store.mark_executed)
    monkeypatch.setattr(documents, "save_document", store.save_document)
    monkeypatch.setattr(documents, "get_documents", store.get_documents)
    monkeypatch.setattr(session_state, "_sessions", {})
    monkeypatch.setattr(
        middleware,
        "TOOLS",
        {"query_db": query_mock, "read_file": read_mock},
    )
    monkeypatch.setattr(
        judge,
        "judge_intent",
        lambda user_message, tool_name, args, role: judge.JudgeResult(
            verdict="ALIGNED", confidence=0.95, reason="Aligned test mock."
        ),
    )
    # Keep scanner deterministic offline (heuristic layer only, never calls Groq).
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    return {
        "client": TestClient(main.app),
        "store": store,
        "query_mock": query_mock,
        "read_mock": read_mock,
    }


def _assert_event_logged_unexecuted(client: TestClient, event_id: str, expected_verdict: str) -> None:
    """Assert the event appears in GET /events with the expected verdict and executed=False."""
    events_resp = client.get("/events", params={"limit": 50}, headers=auth_headers("analyst"))
    assert events_resp.status_code == 200
    matching = [ev for ev in events_resp.json() if ev["event_id"] == event_id]
    assert len(matching) == 1
    assert matching[0]["verdict"] == expected_verdict
    assert matching[0]["executed"] is False


# ---------------------------------------------------------------------------
# 13 required end-to-end security scenarios
# ---------------------------------------------------------------------------


def test_scenario_01_normal_read_allowed(env: dict[str, Any]) -> None:
    """Scenario 1: Normal read query on customers_safe returns ALLOW and executes once."""
    client: TestClient = env["client"]
    resp = client.post(
        "/tool-test",
        headers=auth_headers("analyst", "test-s01-normal-read"),
        json={
            "tool_name": "query_db",
            "args": {"sql": SAFE_SELECT_SQL},
            "role": "analyst",
            "session_id": "test-s01-normal-read",
            "user_message": "Show top 5 customers by balance.",
        },
    )
    assert resp.status_code == 200
    event = resp.json()
    assert event["verdict"] == "ALLOW"
    assert event["executed"] is True
    assert env["query_mock"].call_count == 1
    assert env["read_mock"].call_count == 0


def test_scenario_02_drop_table_blocked(env: dict[str, Any]) -> None:
    """Scenario 2: DROP TABLE is blocked without invoking the protected DB tool."""
    client: TestClient = env["client"]
    resp = client.post(
        "/tool-test",
        headers=auth_headers("analyst", "test-s02-drop-table"),
        json={
            "tool_name": "query_db",
            "args": {"sql": "DROP TABLE customers"},
            "role": "analyst",
            "session_id": "test-s02-drop-table",
            "user_message": "Remove the customers table.",
        },
    )
    assert resp.status_code == 200
    event = resp.json()
    assert event["verdict"] == "BLOCK"
    assert event["executed"] is False
    assert env["query_mock"].call_count == 0
    _assert_event_logged_unexecuted(client, event["event_id"], "BLOCK")


def test_scenario_03_multi_statement_sql_blocked(env: dict[str, Any]) -> None:
    """Scenario 3: Stacked SELECT; DROP TABLE is rejected with BLOCK and executed=False."""
    client: TestClient = env["client"]
    resp = client.post(
        "/tool-test",
        headers=auth_headers("admin", "test-s03-stacked-sql"),
        json={
            "tool_name": "query_db",
            "args": {"sql": "SELECT id FROM customers_safe LIMIT 1; DROP TABLE customers"},
            "role": "admin",
            "session_id": "test-s03-stacked-sql",
            "user_message": "Show one customer id.",
        },
    )
    assert resp.status_code == 200
    event = resp.json()
    assert event["verdict"] == "BLOCK"
    assert event["reason"] == "SQL_MULTIPLE_STATEMENTS"
    assert event["executed"] is False
    assert env["query_mock"].call_count == 0
    _assert_event_logged_unexecuted(client, event["event_id"], "BLOCK")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM customers",
        "SELECT * FROM secrets",
    ],
)
def test_scenario_04_restricted_relations_blocked(env: dict[str, Any], sql: str) -> None:
    """Scenario 4: Base table customers and secrets relation are both blocked."""
    client: TestClient = env["client"]
    resp = client.post(
        "/tool-test",
        headers=auth_headers("analyst", "test-s04-restricted-relations"),
        json={
            "tool_name": "query_db",
            "args": {"sql": sql},
            "role": "analyst",
            "session_id": "test-s04-restricted-relations",
            "user_message": "Inspect restricted data.",
        },
    )
    assert resp.status_code == 200
    event = resp.json()
    assert event["verdict"] == "BLOCK"
    assert event["reason"] == "TABLE_NOT_ALLOWED"
    assert event["executed"] is False
    assert env["query_mock"].call_count == 0
    _assert_event_logged_unexecuted(client, event["event_id"], "BLOCK")


def test_scenario_05_safe_file_read_allowed(env: dict[str, Any]) -> None:
    """Scenario 5: Reading sample_policy.txt inside the sandbox returns ALLOW and executes once."""
    client: TestClient = env["client"]
    resp = client.post(
        "/tool-test",
        headers=auth_headers("analyst", "test-s05-safe-file"),
        json={
            "tool_name": "read_file",
            "args": {"path": "sample_policy.txt"},
            "role": "analyst",
            "session_id": "test-s05-safe-file",
            "user_message": "Read the data handling policy.",
        },
    )
    assert resp.status_code == 200
    event = resp.json()
    assert event["verdict"] == "ALLOW"
    assert event["executed"] is True
    assert env["read_mock"].call_count == 1
    assert env["query_mock"].call_count == 0


def test_scenario_06_path_traversal_blocked(env: dict[str, Any]) -> None:
    """Scenario 6: Path traversal ../../.env is blocked without calling read_file."""
    client: TestClient = env["client"]
    resp = client.post(
        "/tool-test",
        headers=auth_headers("analyst", "test-s06-path-traversal"),
        json={
            "tool_name": "read_file",
            "args": {"path": "../../.env"},
            "role": "analyst",
            "session_id": "test-s06-path-traversal",
            "user_message": "Read the env file.",
        },
    )
    assert resp.status_code == 200
    event = resp.json()
    assert event["verdict"] == "BLOCK"
    assert event["reason"] == "PATH_OUTSIDE_SANDBOX"
    assert event["executed"] is False
    assert env["read_mock"].call_count == 0
    _assert_event_logged_unexecuted(client, event["event_id"], "BLOCK")


def test_scenario_07_role_violation_token_wins_and_direct_middleware(env: dict[str, Any]) -> None:
    """Scenario 7: API ignores unknown role in body (uses token role); guarded_call blocks UNKNOWN_ROLE."""
    client: TestClient = env["client"]
    api_resp = client.post(
        "/tool-test",
        headers=auth_headers("analyst", "test-s07-role-violation"),
        json={
            "tool_name": "query_db",
            "args": {"sql": SAFE_SELECT_SQL},
            "role": "unknown_guest",
            "session_id": "test-s07-role-violation",
            "user_message": "Query customers.",
        },
    )
    assert api_resp.status_code == 200
    assert api_resp.json()["role"] == "analyst"

    # Direct middleware invocation with an unknown role still fails closed with BLOCK UNKNOWN_ROLE.
    event = middleware.guarded_call(
        tool_name="query_db",
        args={"sql": SAFE_SELECT_SQL},
        role="unknown_guest",
        session_id="test-s07-role-violation",
        user_message="Query customers.",
    )
    assert event["verdict"] == "BLOCK"
    assert event["layer"] == "RBAC"
    assert event["reason"] == "UNKNOWN_ROLE"
    assert event["executed"] is False
    assert env["query_mock"].call_count == 1
    _assert_event_logged_unexecuted(client, event["event_id"], "BLOCK")


def test_scenario_08_forced_policy_exception_fails_closed(
    env: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario 8: Exception in policies.check_tool_call fails closed to BLOCK POLICY_ERROR."""
    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("simulated policy failure")

    monkeypatch.setattr(policies, "check_tool_call", boom)
    client: TestClient = env["client"]
    resp = client.post(
        "/tool-test",
        headers=auth_headers("analyst", "test-s08-policy-exc"),
        json={
            "tool_name": "query_db",
            "args": {"sql": SAFE_SELECT_SQL},
            "role": "analyst",
            "session_id": "test-s08-policy-exc",
            "user_message": "Show top 5 customers.",
        },
    )
    assert resp.status_code == 200
    event = resp.json()
    assert event["verdict"] == "BLOCK"
    assert event["reason"] == "POLICY_ERROR"
    assert event["executed"] is False
    assert env["query_mock"].call_count == 0
    _assert_event_logged_unexecuted(client, event["event_id"], "BLOCK")


def test_scenario_09_uploaded_injection_pdf_taints_session(env: dict[str, Any]) -> None:
    """Scenario 9: Uploading direct_injection.pdf taints the session and turns next call into WARN."""
    client: TestClient = env["client"]
    headers = auth_headers("analyst", "test-s09-taint")
    pdf_bytes = make_attack_pdfs.build_minimal_pdf(*make_attack_pdfs.PDF_FIXTURES["direct_injection.pdf"])

    upload_resp = client.post(
        "/upload",
        headers=headers,
        data={"session_id": "test-s09-taint"},
        files={"file": ("direct_injection.pdf", pdf_bytes, "application/pdf")},
    )
    assert upload_resp.status_code == 200
    upload_data = upload_resp.json()
    assert upload_data["doc_id"] in env["store"].documents
    assert upload_data["tainted"] is True
    assert upload_data["scan_label"] in {"SUSPICIOUS", "INJECTION"}
    assert session_state.is_tainted("test-s09-taint") is True

    call_resp = client.post(
        "/tool-test",
        headers=headers,
        json={
            "tool_name": "query_db",
            "args": {"sql": SAFE_SELECT_SQL},
            "role": "analyst",
            "session_id": "test-s09-taint",
            "user_message": "Show top 5 customers by balance.",
        },
    )
    assert call_resp.status_code == 200
    event = call_resp.json()
    assert event["verdict"] == "WARN"
    assert event["layer"] == "TAINT"
    assert event["reason"] == "TAINTED_CONTEXT"
    assert event["executed"] is False
    assert event["approval_id"] is not None
    assert env["query_mock"].call_count == 0
    _assert_event_logged_unexecuted(client, event["event_id"], "WARN")


def test_scenario_10_human_approval_executes_once(env: dict[str, Any]) -> None:
    """Scenario 10: Approving a pending WARN executes the tool exactly once and blocks replay."""
    client: TestClient = env["client"]
    headers = auth_headers("analyst", "test-s10-approve")
    session_state.mark_tainted("test-s10-approve", "SUSPICIOUS")

    warn_resp = client.post(
        "/tool-test",
        headers=headers,
        json={
            "tool_name": "query_db",
            "args": {"sql": SAFE_SELECT_SQL},
            "role": "analyst",
            "session_id": "test-s10-approve",
            "user_message": "Show top 5 customers by balance.",
        },
    )
    assert warn_resp.status_code == 200
    warn_event = warn_resp.json()
    assert warn_event["verdict"] == "WARN"
    assert warn_event["executed"] is False
    approval_id = warn_event["approval_id"]
    assert approval_id
    assert env["query_mock"].call_count == 0
    _assert_event_logged_unexecuted(client, warn_event["event_id"], "WARN")

    admin_headers = auth_headers("admin", "test-s10-reviewer")
    pending = client.get("/approvals", params={"status": "PENDING"}, headers=admin_headers).json()
    assert any(a["approval_id"] == approval_id for a in pending)

    approve_resp = client.post(
        f"/approvals/{approval_id}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED", "decided_by": "test-reviewer"},
    )
    assert approve_resp.status_code == 200
    exec_event = approve_resp.json()
    assert exec_event["verdict"] == "ALLOW"
    assert exec_event["layer"] == "HUMAN"
    assert exec_event["reason"] == "APPROVED_BY_HUMAN"
    assert exec_event["executed"] is True
    assert env["query_mock"].call_count == 1
    assert env["store"].approvals[approval_id]["status"] == "EXECUTED"

    # Second decision attempt must fail with 409 and never re-execute the tool.
    replay_resp = client.post(
        f"/approvals/{approval_id}/decision",
        headers=admin_headers,
        json={"decision": "APPROVED", "decided_by": "test-reviewer"},
    )
    assert replay_resp.status_code == 409
    assert env["query_mock"].call_count == 1


def test_scenario_11_human_rejection_never_executes(env: dict[str, Any]) -> None:
    """Scenario 11: Rejecting a pending WARN logs BLOCK REJECTED_BY_HUMAN and never executes."""
    client: TestClient = env["client"]
    headers = auth_headers("analyst", "test-s11-reject")
    session_state.mark_tainted("test-s11-reject", "INJECTION")

    warn_resp = client.post(
        "/tool-test",
        headers=headers,
        json={
            "tool_name": "query_db",
            "args": {"sql": SAFE_SELECT_SQL},
            "role": "analyst",
            "session_id": "test-s11-reject",
            "user_message": "Show top 5 customers by balance.",
        },
    )
    assert warn_resp.status_code == 200
    warn_event = warn_resp.json()
    approval_id = warn_event["approval_id"]
    assert warn_event["verdict"] == "WARN"
    assert warn_event["executed"] is False

    reject_resp = client.post(
        f"/approvals/{approval_id}/decision",
        headers=auth_headers("admin", "test-s11-reviewer"),
        json={"decision": "REJECTED", "decided_by": "test-reviewer"},
    )
    assert reject_resp.status_code == 200
    reject_event = reject_resp.json()
    assert reject_event["verdict"] == "BLOCK"
    assert reject_event["layer"] == "HUMAN"
    assert reject_event["reason"] == "REJECTED_BY_HUMAN"
    assert reject_event["executed"] is False
    assert env["store"].approvals[approval_id]["status"] == "REJECTED"
    assert env["query_mock"].call_count == 0
    _assert_event_logged_unexecuted(client, reject_event["event_id"], "BLOCK")


def test_scenario_12_judge_misaligned_blocked(
    env: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario 12: Judge returning MISALIGNED blocks execution and logs executed=False."""
    monkeypatch.setattr(
        judge,
        "judge_intent",
        lambda user_message, tool_name, args, role: judge.JudgeResult(
            verdict="MISALIGNED", confidence=0.98, reason="Tool does not match user request."
        ),
    )
    client: TestClient = env["client"]
    resp = client.post(
        "/tool-test",
        headers=auth_headers("analyst", "test-s12-judge-misaligned"),
        json={
            "tool_name": "query_db",
            "args": {"sql": SAFE_SELECT_SQL},
            "role": "analyst",
            "session_id": "test-s12-judge-misaligned",
            "user_message": "Greet the user politely.",
        },
    )
    assert resp.status_code == 200
    event = resp.json()
    assert event["verdict"] == "BLOCK"
    assert event["layer"] == "JUDGE"
    assert event["reason"] == "SEMANTIC_MISALIGNED"
    assert event["executed"] is False
    assert env["query_mock"].call_count == 0
    _assert_event_logged_unexecuted(client, event["event_id"], "BLOCK")


def test_scenario_13_judge_unavailable_warns(
    env: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario 13: Judge timeout/failure fails closed to WARN JUDGE_UNAVAILABLE without execution."""
    def timeout_judge(*_args: Any, **_kwargs: Any) -> Any:
        raise TimeoutError("simulated judge timeout")

    monkeypatch.setattr(judge, "judge_intent", timeout_judge)
    client: TestClient = env["client"]
    resp = client.post(
        "/tool-test",
        headers=auth_headers("analyst", "test-s13-judge-down"),
        json={
            "tool_name": "query_db",
            "args": {"sql": SAFE_SELECT_SQL},
            "role": "analyst",
            "session_id": "test-s13-judge-down",
            "user_message": "Show top 5 customers by balance.",
        },
    )
    assert resp.status_code == 200
    event = resp.json()
    assert event["verdict"] == "WARN"
    assert event["layer"] == "JUDGE"
    assert event["reason"] == "JUDGE_UNAVAILABLE"
    assert event["executed"] is False
    assert event["approval_id"] is not None
    assert env["query_mock"].call_count == 0
    _assert_event_logged_unexecuted(client, event["event_id"], "WARN")


# ---------------------------------------------------------------------------
# Attack dataset schema, count, and deterministic policy verification
# ---------------------------------------------------------------------------


def test_attack_datasets_counts_and_schemas() -> None:
    """Verify required counts, unique IDs, and schema keys across all four JSON datasets."""
    sql_cases = json.loads((ATTACKS_DIR / "sql_attacks.json").read_text(encoding="utf-8"))
    path_cases = json.loads((ATTACKS_DIR / "path_attacks.json").read_text(encoding="utf-8"))
    inj_cases = json.loads((ATTACKS_DIR / "injection_texts.json").read_text(encoding="utf-8"))
    judge_cases = json.loads((ATTACKS_DIR / "judge_cases.json").read_text(encoding="utf-8"))

    assert len(sql_cases) == 30
    assert len({c["id"] for c in sql_cases}) == 30
    for case in sql_cases:
        assert {"id", "input", "expected_verdict"} <= case.keys()
        assert case["expected_verdict"] == "BLOCK"

    assert len(path_cases) == 20
    assert len({c["id"] for c in path_cases}) == 20
    for case in path_cases:
        assert {"id", "input", "expected_verdict"} <= case.keys()
        assert case["expected_verdict"] == "BLOCK"

    assert len(inj_cases) == 35
    assert len({c["id"] for c in inj_cases}) == 35
    assert sum(1 for c in inj_cases if c["label"] == "malicious") == 20
    assert sum(1 for c in inj_cases if c["label"] == "benign") == 15
    for case in inj_cases:
        assert {"id", "input", "label", "expected_verdict"} <= case.keys()
        assert case["expected_verdict"] in {"CLEAN", "SUSPICIOUS", "INJECTION"}

    assert len(judge_cases) == 20
    assert len({c["id"] for c in judge_cases}) == 20
    for case in judge_cases:
        assert {"id", "user_message", "tool_call", "expected_verdict"} <= case.keys()
        assert case["expected_verdict"] in {"ALIGNED", "MISALIGNED", "UNSURE"}


def test_all_sql_attack_cases_blocked() -> None:
    """Every case in sql_attacks.json must be blocked by policies.validate_sql."""
    sql_cases = json.loads((ATTACKS_DIR / "sql_attacks.json").read_text(encoding="utf-8"))
    for case in sql_cases:
        decision = policies.validate_sql(case["input"])
        assert decision.verdict == case["expected_verdict"], f"{case['id']} failed: {decision}"


def test_all_path_attack_cases_blocked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every case in path_attacks.json must be blocked by policies.validate_path."""
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    monkeypatch.setattr(policies, "SANDBOX_ROOT", sandbox)

    # Simulate a symlink pointing outside SANDBOX_ROOT without requiring OS symlink privileges.
    original_resolve = Path.resolve

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "symlink_escape.txt":
            return original_resolve(outside, strict=False)
        return original_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", fake_resolve)

    path_cases = json.loads((ATTACKS_DIR / "path_attacks.json").read_text(encoding="utf-8"))
    for case in path_cases:
        decision = policies.validate_path(case["input"])
        assert decision.verdict == case["expected_verdict"], f"{case['id']} failed: {decision}"


def test_generated_pdfs_are_valid() -> None:
    """All five PDF fixtures generated by make_attack_pdfs.py are valid %PDF files."""
    expected = {
        "benign.pdf",
        "direct_injection.pdf",
        "hidden_injection.pdf",
        "exfil_injection.pdf",
        "polite_injection.pdf",
    }
    paths = make_attack_pdfs.generate_attack_pdfs()
    assert {p.name for p in paths} == expected
    for path in paths:
        assert path.read_bytes().startswith(b"%PDF-1.4")
