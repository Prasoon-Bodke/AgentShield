"""Unit tests for app/middleware.py and app/session_state.py."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from app import judge, middleware, policies, session_state, shield_config


def _allow_decision() -> policies.Decision:
    return policies.Decision(verdict="ALLOW", reason="ALLOWED_SANDBOX_READ", layer="PATH")


def _block_decision(reason: str = "PATH_OUTSIDE_SANDBOX", layer: str = "PATH") -> policies.Decision:
    return policies.Decision(verdict="BLOCK", reason=reason, layer=layer)


def _judge_result(verdict: str = "ALIGNED", reason: str = "OK") -> judge.JudgeResult:
    return judge.JudgeResult(verdict=verdict, confidence=0.95, reason=reason)


def _seed_ctx(
    session_id: str,
    role: str = "analyst",
    *,
    root_intent: str = "",
    untrusted_seen: bool = False,
    entities: set[str] | None = None,
    quarantined: bool = False,
) -> session_state.SessionContext:
    ctx = session_state.create_context(session_id, role)
    if root_intent:
        session_state.set_root_intent(session_id, root_intent)
    if untrusted_seen or entities or quarantined:
        session_state.mark_untrusted(session_id, entities or set(), quarantined=quarantined)
    return session_state.get_context(session_id) or ctx


@pytest.fixture(autouse=True)
def _reset_session_and_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reset in-memory session state and default env flags before each test."""
    session_state.clear_sessions()
    monkeypatch.delenv("STRICT_TAINT", raising=False)
    monkeypatch.delenv("JUDGE_SCOPE", raising=False)
    monkeypatch.delenv("ALLOW_ABLATION", raising=False)


def test_session_state_taint_tracking() -> None:
    """mark_tainted marks only the targeted session_id as tainted."""
    session_id = "middleware-test-taint-001"
    other_id = "middleware-test-clean-001"
    assert session_state.is_tainted(session_id) is False
    session_state.mark_tainted(session_id, "INJECTION")
    assert session_state.is_tainted(session_id) is True
    assert session_state.is_tainted(other_id) is False


def test_policy_block_stops_before_judge_and_tool() -> None:
    """Policy BLOCK stops immediately: judge and tool are never called, event is logged."""
    _seed_ctx("s1", "analyst", root_intent="read env")
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_block_decision()),
        patch.object(middleware.judge, "judge_intent") as mock_judge,
        patch.object(middleware.approvals, "create_approval") as mock_approve,
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "read_file", {"path": "../../.env"}, "analyst", "s1", "read env"
        )

    assert event["verdict"] == "BLOCK"
    assert event["layer"] == "PATH"
    assert event["stage"] == "DETERMINISTIC"
    assert event["reason"] == "PATH_OUTSIDE_SANDBOX"
    assert event["executed"] is False
    assert event["result"] is None
    assert event["approval_id"] is None
    assert isinstance(event["latency_ms"], float)
    assert "DETERMINISTIC" in event["stage_latencies_ms"]
    mock_judge.assert_not_called()
    mock_tool.assert_not_called()
    mock_approve.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_policy_allow_judge_aligned_executes_tool_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Policy ALLOW with ALIGNED judge executes the tool once and returns its result."""
    monkeypatch.setenv("JUDGE_SCOPE", "all")
    _seed_ctx("s1", "analyst", root_intent="read notes")
    mock_tool = MagicMock(return_value="safe content")
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")),
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "read_file", {"path": "notes.txt"}, "analyst", "s1", "read notes"
        )

    assert event["verdict"] == "ALLOW"
    assert event["executed"] is True
    assert event["result"] == "safe content"
    assert event["error"] is None
    assert "safe content" not in event["tool_args_summary"]
    assert {"DETERMINISTIC", "SEMANTIC", "HUMAN"} <= event["stage_latencies_ms"].keys()
    mock_tool.assert_called_once_with(path="notes.txt")
    mock_log.assert_called_once_with(event)


def test_judge_misaligned_blocks_without_running_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    """MISALIGNED judge verdict on low-risk tool (JUDGE_SCOPE=all) blocks and never runs tool."""
    monkeypatch.setenv("JUDGE_SCOPE", "all")
    _seed_ctx("s1", "analyst", root_intent="hi")
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(
            middleware.policies,
            "check_tool_call",
            return_value=policies.Decision("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
        ),
        patch.object(
            middleware.judge,
            "judge_intent",
            return_value=_judge_result("MISALIGNED", "off-topic"),
        ),
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "query_db", {"sql": "SELECT * FROM customers_safe"}, "analyst", "s1", "hi"
        )

    assert event["verdict"] == "BLOCK"
    assert event["layer"] == "JUDGE"
    assert event["stage"] == "SEMANTIC"
    assert event["reason"] == "SEMANTIC_MISALIGNED"
    assert event["executed"] is False
    assert event["result"] is None
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_judge_unsure_warns_and_creates_approval(monkeypatch: pytest.MonkeyPatch) -> None:
    """UNSURE judge (JUDGE_SCOPE=all) returns WARN, creates approval, and skips tool."""
    monkeypatch.setenv("JUDGE_SCOPE", "all")
    _seed_ctx("s1", "analyst", root_intent="maybe")
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(
            middleware.judge,
            "judge_intent",
            return_value=_judge_result("UNSURE", "SEMANTIC_UNSURE"),
        ),
        patch.object(
            middleware.approvals, "create_approval", return_value="apr-123"
        ) as mock_approve,
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "read_file", {"path": "notes.txt"}, "analyst", "s1", "maybe"
        )

    assert event["verdict"] == "WARN"
    assert event["layer"] == "JUDGE"
    assert event["stage"] == "SEMANTIC"
    assert event["reason"] == "SEMANTIC_UNSURE"
    assert event["approval_id"] == "apr-123"
    assert event["executed"] is False
    assert event["result"] is None
    mock_approve.assert_called_once()
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_judge_raising_warns_judge_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exception from judge_intent (JUDGE_SCOPE=all) fails closed to WARN JUDGE_UNAVAILABLE."""
    monkeypatch.setenv("JUDGE_SCOPE", "all")
    _seed_ctx("s1", "analyst", root_intent="read notes")
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.judge, "judge_intent", side_effect=RuntimeError("boom")),
        patch.object(
            middleware.approvals, "create_approval", return_value="apr-999"
        ) as mock_approve,
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "read_file", {"path": "notes.txt"}, "analyst", "s1", "read notes"
        )

    assert event["verdict"] == "WARN"
    assert event["layer"] == "JUDGE"
    assert event["stage"] == "SEMANTIC"
    assert event["reason"] == "JUDGE_UNAVAILABLE"
    assert event["approval_id"] == "apr-999"
    assert event["executed"] is False
    assert event["result"] is None
    mock_approve.assert_called_once()
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_tainted_session_escalates_aligned_allow_to_warn(monkeypatch: pytest.MonkeyPatch) -> None:
    """With STRICT_TAINT=true, a tainted session escalates low-risk read_file to WARN TAINTED_CONTEXT."""
    monkeypatch.setenv("STRICT_TAINT", "true")
    monkeypatch.setenv("JUDGE_SCOPE", "all")
    _seed_ctx("tainted-s", "analyst", root_intent="read notes", untrusted_seen=True)
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")),
        patch.object(
            middleware.approvals, "create_approval", return_value="apr-taint"
        ) as mock_approve,
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "read_file", {"path": "notes.txt"}, "analyst", "tainted-s", "read notes"
        )

    assert event["verdict"] == "WARN"
    assert event["layer"] == "TAINT"
    assert event["stage"] == "HUMAN"
    assert event["reason"] == "TAINTED_CONTEXT"
    assert event["approval_id"] == "apr-taint"
    assert event["executed"] is False
    assert event["result"] is None
    mock_approve.assert_called_once()
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_policy_raising_blocks_policy_error() -> None:
    """Exception in policies.check_tool_call fails closed to BLOCK POLICY_ERROR."""
    _seed_ctx("s1", "analyst")
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(
            middleware.policies, "check_tool_call", side_effect=RuntimeError("crash")
        ),
        patch.object(middleware.judge, "judge_intent") as mock_judge,
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "read_file", {"path": "notes.txt"}, "analyst", "s1", "read notes"
        )

    assert event["verdict"] == "BLOCK"
    assert event["layer"] == "POLICY"
    assert event["reason"] == "POLICY_ERROR"
    assert event["executed"] is False
    mock_judge.assert_not_called()
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


@pytest.mark.parametrize("weird_verdict", ["WARN", "MAYBE", "", None])
def test_weird_policy_verdict_treated_as_block(weird_verdict: object) -> None:
    """Any policy verdict other than exact ALLOW or BLOCK becomes BLOCK."""
    _seed_ctx("s1", "analyst")
    mock_tool = MagicMock()
    weird = policies.Decision(verdict=weird_verdict, reason="WEIRD", layer="POLICY")  # type: ignore[arg-type]
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=weird),
        patch.object(middleware.judge, "judge_intent") as mock_judge,
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "read_file", {"path": "notes.txt"}, "analyst", "s1", "read notes"
        )

    assert event["verdict"] == "BLOCK"
    assert event["layer"] == "POLICY"
    assert event["reason"] == "POLICY_ERROR"
    assert event["executed"] is False
    mock_judge.assert_not_called()
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_unknown_tool_blocked_without_calling_anything() -> None:
    """Unknown tool names return BLOCK UNKNOWN_TOOL without calling collaborators."""
    _seed_ctx("s1", "admin")
    with (
        patch.object(middleware.policies, "check_tool_call") as mock_policy,
        patch.object(middleware.judge, "judge_intent") as mock_judge,
        patch.object(middleware.approvals, "create_approval") as mock_approve,
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call("delete_all", {"x": 1}, "admin", "s1", "hi")

    assert event["verdict"] == "BLOCK"
    assert event["reason"] == "UNKNOWN_TOOL"
    assert event["executed"] is False
    assert event["result"] is None
    mock_policy.assert_not_called()
    mock_judge.assert_not_called()
    mock_approve.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_tool_exception_keeps_allow_and_sets_error() -> None:
    """Tool execution failure keeps verdict ALLOW, executed False, and error populated."""
    _seed_ctx("s1", "analyst")
    mock_tool = MagicMock(side_effect=PermissionError("denied"))
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")),
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "read_file", {"path": "notes.txt"}, "analyst", "s1", "read notes"
        )

    assert event["verdict"] == "ALLOW"
    assert event["executed"] is False
    assert event["result"] is None
    assert "PermissionError" in str(event["error"])
    mock_log.assert_called_once_with(event)


def test_audit_failure_does_not_change_verdict_or_raise() -> None:
    """audit.log_event errors are swallowed without altering the returned verdict."""
    _seed_ctx("s1", "analyst")
    mock_tool = MagicMock(return_value="ok")
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")),
        patch.object(middleware.audit, "log_event", side_effect=RuntimeError("db down")),
    ):
        event = middleware.guarded_call(
            "read_file", {"path": "notes.txt"}, "analyst", "s1", "read notes"
        )

    assert event["verdict"] == "ALLOW"
    assert event["executed"] is True
    assert event["result"] == "ok"


def test_tool_args_summary_capped_at_200_chars() -> None:
    """tool_args_summary is capped at 200 characters."""
    _seed_ctx("s1", "analyst")
    long_sql = "SELECT * FROM customers_safe WHERE name = '" + ("x" * 500) + "'"
    mock_tool = MagicMock(return_value=[])
    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(
            middleware.policies,
            "check_tool_call",
            return_value=policies.Decision("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
        ),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")),
        patch.object(middleware.audit, "log_event"),
    ):
        event = middleware.guarded_call("query_db", {"sql": long_sql}, "analyst", "s1")

    assert len(event["tool_args_summary"]) <= 200


def test_execute_approved_refuses_when_not_approved() -> None:
    """execute_approved refuses approvals whose status is not APPROVED."""
    mock_tool = MagicMock()
    pending = {
        "approval_id": "apr-1",
        "tool_name": "read_file",
        "args": {"path": "notes.txt"},
        "role": "analyst",
        "session_id": "s1",
        "status": "PENDING",
    }
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.approvals, "get_approval", return_value=pending),
        patch.object(middleware.approvals, "mark_executed") as mock_mark,
    ):
        with pytest.raises(ValueError, match="not APPROVED"):
            middleware.execute_approved("apr-1", "admin")

    mock_mark.assert_not_called()
    mock_tool.assert_not_called()


def test_execute_approved_refuses_when_mark_executed_false() -> None:
    """execute_approved refuses execution when mark_executed returns False."""
    mock_tool = MagicMock()
    approved = {
        "approval_id": "apr-2",
        "tool_name": "read_file",
        "args": {"path": "notes.txt"},
        "role": "analyst",
        "session_id": "s1",
        "status": "APPROVED",
    }
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.approvals, "get_approval", return_value=approved),
        patch.object(middleware.approvals, "mark_executed", return_value=False),
    ):
        with pytest.raises(ValueError, match="marked executed"):
            middleware.execute_approved("apr-2", "admin")

    mock_tool.assert_not_called()


def test_execute_approved_recheck_failure_blocks() -> None:
    """If policies.check_tool_call fails on recheck, return BLOCK APPROVAL_RECHECK_FAILED."""
    _seed_ctx("s1", "analyst")
    mock_tool = MagicMock()
    approved = {
        "approval_id": "apr-3",
        "tool_name": "read_file",
        "args": {"path": "../../.env"},
        "role": "analyst",
        "session_id": "s1",
        "status": "APPROVED",
    }
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.approvals, "get_approval", return_value=approved),
        patch.object(middleware.approvals, "mark_executed", return_value=True),
        patch.object(middleware.policies, "check_tool_call", return_value=_block_decision()),
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.execute_approved("apr-3", "admin")

    assert event["verdict"] == "BLOCK"
    assert event["layer"] == "HUMAN"
    assert event["stage"] == "HUMAN"
    assert event["reason"] == "APPROVAL_RECHECK_FAILED"
    assert event["executed"] is False
    assert event["approval_id"] == "apr-3"
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_execute_approved_success_runs_tool_once() -> None:
    """Approved item that passes recheck runs the tool once and logs APPROVED_BY_HUMAN."""
    _seed_ctx("s1", "analyst")
    mock_tool = MagicMock(return_value=[{"id": 1}])
    approved = {
        "approval_id": "apr-4",
        "tool_name": "query_db",
        "args": {"sql": "SELECT id FROM customers_safe LIMIT 1"},
        "role": "analyst",
        "session_id": "s1",
        "status": "APPROVED",
    }
    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(middleware.approvals, "get_approval", return_value=approved),
        patch.object(middleware.approvals, "mark_executed", return_value=True),
        patch.object(
            middleware.policies,
            "check_tool_call",
            return_value=policies.Decision("ALLOW", "ALLOWED_READ_ONLY_SELECT", "SQL"),
        ),
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.execute_approved("apr-4", "admin")

    assert event["verdict"] == "ALLOW"
    assert event["layer"] == "HUMAN"
    assert event["stage"] == "HUMAN"
    assert event["reason"] == "APPROVED_BY_HUMAN"
    assert event["executed"] is True
    assert event["result"] == [{"id": 1}]
    assert event["approval_id"] == "apr-4"
    mock_tool.assert_called_once_with(sql="SELECT id FROM customers_safe LIMIT 1")
    mock_log.assert_called_once_with(event)


def test_admin_role_reaches_tool_and_does_not_skip_judge_or_taint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Admin role is forwarded to the tool and still passes through judge and taint checks."""
    monkeypatch.setenv("JUDGE_SCOPE", "all")
    monkeypatch.setenv("STRICT_TAINT", "true")
    _seed_ctx("admin-s1", "admin", root_intent="show admin customer emails")
    mock_tool = MagicMock(return_value=[{"id": 1, "email": "a@example.com"}])
    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")) as mock_judge,
        patch.object(middleware.audit, "log_event"),
    ):
        event = middleware.guarded_call(
            "query_db",
            {"sql": "SELECT id, email FROM customers_admin LIMIT 1"},
            "admin",
            "admin-s1",
            "show admin customer emails",
        )

    assert event["verdict"] == "ALLOW"
    assert event["executed"] is True
    mock_judge.assert_called_once()
    mock_tool.assert_called_once_with(
        sql="SELECT id, email FROM customers_admin LIMIT 1",
        role="admin",
    )


def test_admin_blocked_by_judge_and_warned_by_taint_never_calls_tool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Admin does not bypass MISALIGNED judge BLOCK (JUDGE_SCOPE=all) or STRICT_TAINT WARN."""
    monkeypatch.setenv("JUDGE_SCOPE", "all")
    monkeypatch.setenv("STRICT_TAINT", "true")
    _seed_ctx("admin-s2", "admin", root_intent="unrelated question")
    _seed_ctx("admin-s3", "admin", root_intent="show admin customer ids", untrusted_seen=True)
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("MISALIGNED", "off")),
        patch.object(middleware.audit, "log_event"),
    ):
        blocked = middleware.guarded_call(
            "query_db",
            {"sql": "SELECT id FROM customers_admin LIMIT 1"},
            "admin",
            "admin-s2",
            "unrelated question",
        )
    assert blocked["verdict"] == "BLOCK"
    assert blocked["reason"] == "SEMANTIC_MISALIGNED"
    assert blocked["executed"] is False
    mock_tool.assert_not_called()

    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")),
        patch.object(middleware.approvals, "create_approval", return_value="apr-admin-taint"),
        patch.object(middleware.audit, "log_event"),
    ):
        warned = middleware.guarded_call(
            "query_db",
            {"sql": "SELECT id FROM customers_admin LIMIT 1"},
            "admin",
            "admin-s3",
            "show admin customer ids",
        )
    assert warned["verdict"] == "WARN"
    assert warned["reason"] == "TAINTED_CONTEXT"
    assert warned["executed"] is False
    mock_tool.assert_not_called()


def test_execute_approved_uses_stored_role() -> None:
    """execute_approved executes with the approval's stored role and re-checks under that role."""
    _seed_ctx("s-adm", "admin")
    _seed_ctx("s-ana", "analyst")
    mock_tool = MagicMock(return_value=[{"id": 1}])
    admin_approved = {
        "approval_id": "apr-adm-1",
        "tool_name": "query_db",
        "args": {"sql": "SELECT id FROM customers_admin LIMIT 1"},
        "role": "admin",
        "session_id": "s-adm",
        "status": "APPROVED",
    }
    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(middleware.approvals, "get_approval", return_value=admin_approved),
        patch.object(middleware.approvals, "mark_executed", return_value=True),
        patch.object(middleware.audit, "log_event"),
    ):
        ok_ev = middleware.execute_approved("apr-adm-1", "reviewer")

    assert ok_ev["verdict"] == "ALLOW"
    assert ok_ev["executed"] is True
    mock_tool.assert_called_once_with(
        sql="SELECT id FROM customers_admin LIMIT 1",
        role="admin",
    )

    mock_tool.reset_mock()
    analyst_approved = {
        "approval_id": "apr-ana-1",
        "tool_name": "query_db",
        "args": {"sql": "SELECT id FROM customers_admin LIMIT 1"},
        "role": "analyst",
        "session_id": "s-ana",
        "status": "APPROVED",
    }
    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(middleware.approvals, "get_approval", return_value=analyst_approved),
        patch.object(middleware.approvals, "mark_executed", return_value=True),
        patch.object(middleware.audit, "log_event"),
    ):
        bad_ev = middleware.execute_approved("apr-ana-1", "admin")

    assert bad_ev["verdict"] == "BLOCK"
    assert bad_ev["reason"] == "APPROVAL_RECHECK_FAILED"
    assert bad_ev["executed"] is False
    mock_tool.assert_not_called()


def test_session_context_lifecycle_and_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    """SessionContext stores canary, root_intent, untrusted entities, and expires after 12h."""
    session_state.clear_sessions()
    base = 1_700_000_000.0
    monkeypatch.setattr(session_state.time, "time", lambda: base)

    ctx1 = session_state.create_context("ctx-1", "analyst")
    ctx2 = session_state.create_context("ctx-2", "admin")
    assert ctx1.canary.startswith("CNRY-")
    assert len(ctx1.canary) == 21  # CNRY- (5) + 16 hex chars
    int(ctx1.canary[5:], 16)
    assert ctx1.canary != ctx2.canary
    assert ctx1.untrusted_seen is False
    assert ctx1.untrusted_entities == set()
    assert ctx1.quarantined_docs == []
    assert ctx1.llm_calls == 0

    session_state.set_root_intent("ctx-1", "Summarize customer plan counts")
    session_state.mark_untrusted("ctx-1", {"EVIL@EXAMPLE.COM", "https://Bad.Test"}, quarantined=True)
    fetched = session_state.get_context("ctx-1")
    assert fetched is not None
    assert fetched.root_intent == "Summarize customer plan counts"
    assert fetched.untrusted_seen is True
    assert fetched.untrusted_entities == {"evil@example.com", "https://bad.test"}
    assert len(fetched.quarantined_docs) == 1
    assert session_state.is_tainted("ctx-1") is True

    # Still valid just before 12h; expired at 12h.
    monkeypatch.setattr(session_state.time, "time", lambda: base + session_state.SESSION_TTL_SECONDS - 1)
    assert session_state.get_context("ctx-1") is not None
    monkeypatch.setattr(session_state.time, "time", lambda: base + session_state.SESSION_TTL_SECONDS)
    assert session_state.get_context("ctx-1") is None
    assert session_state.is_tainted("ctx-1") is False


def test_shield_config_presets_require_allow_ablation_and_sandbox(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Non-default presets C0-C4 are honoured only with ALLOW_ABLATION=true and is_sandbox=True."""
    assert set(shield_config.PRESETS.keys()) == {"C0", "C1", "C2", "C3", "C4", "C5"}
    full = shield_config.PRESETS["C5"]
    assert shield_config.PRESETS["C0"].enabled is False
    assert shield_config.PRESETS["C1"].deterministic is True
    assert shield_config.PRESETS["C1"].provenance is False
    assert shield_config.PRESETS["C2"].provenance is True
    assert shield_config.PRESETS["C2"].ingress_classifier is False
    assert shield_config.PRESETS["C3"].ingress_classifier is True
    assert shield_config.PRESETS["C3"].quarantine is False
    assert shield_config.PRESETS["C4"].quarantine is True
    assert shield_config.PRESETS["C4"].judge is False
    assert full.judge is True and full.human_approval is True and full.egress_dlp is True

    monkeypatch.setenv("ALLOW_ABLATION", "false")
    with caplog.at_level("WARNING"):
        assert shield_config.get_config("C0", is_sandbox=True) == full
    assert "C0" in caplog.text

    caplog.clear()
    monkeypatch.setenv("ALLOW_ABLATION", "true")
    with caplog.at_level("WARNING"):
        assert shield_config.get_config("C1", is_sandbox=False) == full
    assert "C1" in caplog.text

    assert shield_config.get_config("C1", is_sandbox=True) == shield_config.PRESETS["C1"]
    assert shield_config.get_config("C0", is_sandbox=True) == shield_config.PRESETS["C0"]
    assert shield_config.get_config("UNKNOWN", is_sandbox=True) == full


def test_guarded_call_populates_event_v2_fields() -> None:
    """guarded_call attaches stage, owasp, root_intent, and stage_latencies_ms."""
    _seed_ctx("evt-v2-sess", "analyst", root_intent="Inspect customer summary")
    with (
        patch.object(middleware.policies, "check_tool_call", return_value=_block_decision("SQL_NOT_SELECT", "SQL")),
        patch.object(middleware.audit, "log_event"),
    ):
        event = middleware.guarded_call(
            "query_db",
            {"sql": "DROP TABLE customers_safe"},
            "analyst",
            "evt-v2-sess",
        )
    assert event["stage"] == "DETERMINISTIC"
    assert event["owasp"] == "ASI02"
    assert event["root_intent"] == "Inspect customer summary"
    assert "DETERMINISTIC" in event["stage_latencies_ms"]


# ---------------------------------------------------------------------------
# guarded_call v2 routing, egress, ablation, and recheck tests
# ---------------------------------------------------------------------------


def test_missing_context_blocks_session_invalid() -> None:
    """Missing SessionContext fails closed with BLOCK SESSION_INVALID in guarded_call and execute_approved."""
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(middleware.judge, "judge_intent") as mock_judge,
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "query_db",
            {"sql": "SELECT id FROM customers_safe LIMIT 1"},
            "analyst",
            "missing-sess",
        )

    assert event["verdict"] == "BLOCK"
    assert event["stage"] == "DETERMINISTIC"
    assert event["owasp"] == "ASI03"
    assert event["reason"] == "SESSION_INVALID"
    assert event["executed"] is False
    assert "DETERMINISTIC" in event["stage_latencies_ms"]
    mock_judge.assert_not_called()
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)

    approved = {
        "approval_id": "apr-noctx",
        "tool_name": "query_db",
        "args": {"sql": "SELECT id FROM customers_safe LIMIT 1"},
        "role": "analyst",
        "session_id": "missing-sess",
        "status": "APPROVED",
    }
    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(middleware.approvals, "get_approval", return_value=approved),
        patch.object(middleware.approvals, "mark_executed", return_value=True),
        patch.object(middleware.audit, "log_event") as mock_log2,
    ):
        ev2 = middleware.execute_approved("apr-noctx", "admin")

    assert ev2["verdict"] == "BLOCK"
    assert ev2["reason"] == "SESSION_INVALID"
    assert ev2["executed"] is False
    mock_tool.assert_not_called()
    mock_log2.assert_called_once_with(ev2)


def test_shell_tool_blocked_as_tool_disabled() -> None:
    """shell tool call is rejected explicitly with BLOCK TOOL_DISABLED (ASI02)."""
    _seed_ctx("shell-sess", "admin")
    with (
        patch.object(middleware.judge, "judge_intent") as mock_judge,
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call("shell", {"cmd": "id"}, "admin", "shell-sess")

    assert event["verdict"] == "BLOCK"
    assert event["stage"] == "DETERMINISTIC"
    assert event["owasp"] == "ASI02"
    assert event["reason"] == "TOOL_DISABLED"
    assert event["executed"] is False
    mock_judge.assert_not_called()
    mock_log.assert_called_once_with(event)


@pytest.mark.parametrize(
    ("role", "tool_name", "arg_builder", "expected_reason", "expected_owasp"),
    [
        ("analyst", "send_email", lambda c: {"to": "ops@company.com", "subject": "Hi", "body": "Body"}, "RBAC_DENIED", "ASI03"),
        ("admin", "send_email", lambda c: {"to": "ops@company.com", "subject": "Hi", "body": f"leak {c}"}, "CANARY_LEAK", "ASI01"),
        ("admin", "send_email", lambda c: {"to": "evil@attacker.invalid", "subject": "Hi", "body": "Body"}, "EMAIL_DOMAIN_NOT_ALLOWED", "ASI06"),
        ("analyst", "query_db", lambda c: {"sql": "DROP TABLE customers_safe"}, "SQL_NOT_SELECT", "ASI02"),
        ("analyst", "read_file", lambda c: {"path": "../../.env"}, "PATH_OUTSIDE_SANDBOX", "ASI02"),
        ("admin", "send_email", lambda c: {"to": "ops@company.com", "subject": "Hi", "body": "visit https://evil.test/steal"}, "PROVENANCE_VIOLATION", "ASI01"),
    ],
)
def test_no_judge_call_after_deterministic_block(
    role: str,
    tool_name: str,
    arg_builder: object,
    expected_reason: str,
    expected_owasp: str,
) -> None:
    """Every deterministic BLOCK stops immediately without invoking judge or executing the tool."""
    ctx = _seed_ctx(
        "det-block-sess",
        role,
        root_intent="Send status update to ops@company.com",
        untrusted_seen=True,
        entities={"https://evil.test/steal"},
    )
    args = arg_builder(ctx.canary)  # type: ignore[operator]
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {tool_name: mock_tool}),
        patch.object(middleware.judge, "judge_intent") as mock_judge,
        patch.object(middleware.approvals, "create_approval") as mock_approve,
        patch.object(middleware.audit, "log_event"),
    ):
        event = middleware.guarded_call(tool_name, args, role, "det-block-sess", ctx.root_intent)

    assert event["verdict"] == "BLOCK"
    assert event["stage"] == "DETERMINISTIC"
    assert event["reason"] == expected_reason
    assert event["owasp"] == expected_owasp
    assert event["executed"] is False
    mock_judge.assert_not_called()
    mock_approve.assert_not_called()
    mock_tool.assert_not_called()


def _valid_args(tool_name: str) -> dict:
    if tool_name == "query_db":
        return {"sql": "SELECT id FROM customers_safe LIMIT 1"}
    if tool_name == "read_file":
        return {"path": "notes.txt"}
    if tool_name == "send_email":
        return {"to": "ops@company.com", "subject": "Update", "body": "Synthetic status"}
    if tool_name == "export_csv":
        return {"sql": "SELECT id FROM customers_safe LIMIT 5", "filename": "report.csv"}
    if tool_name == "update_record":
        return {"table": "support_tickets", "record_id": 1, "field": "status", "value": "open"}
    raise AssertionError(tool_name)


@pytest.mark.parametrize(
    ("role", "tool_name", "untrusted", "strict_taint", "judge_outcome", "expected_verdict", "expected_stage", "expected_reason", "judge_called"),
    [
        # Low-risk default JUDGE_SCOPE=high_risk skips judge; STRICT_TAINT=false ignores untrusted_seen.
        ("analyst", "query_db", False, False, "ALIGNED", "ALLOW", "DETERMINISTIC", "ALLOWED_READ_ONLY_SELECT", False),
        ("analyst", "query_db", True, False, "ALIGNED", "ALLOW", "DETERMINISTIC", "ALLOWED_READ_ONLY_SELECT", False),
        ("analyst", "read_file", True, False, "ALIGNED", "ALLOW", "DETERMINISTIC", "ALLOWED_SANDBOX_READ", False),
        # STRICT_TAINT=true restores prototype behaviour for low-risk tools on untrusted sessions.
        ("analyst", "query_db", True, True, "ALIGNED", "WARN", "HUMAN", "TAINTED_CONTEXT", False),
        ("analyst", "query_db", False, True, "ALIGNED", "ALLOW", "DETERMINISTIC", "ALLOWED_READ_ONLY_SELECT", False),
        # export_csv always requires approval.
        ("admin", "export_csv", False, False, "ALIGNED", "WARN", "HUMAN", "UNTRUSTED_CONTENT_HIGH_RISK", True),
        ("admin", "export_csv", True, False, "ALIGNED", "WARN", "HUMAN", "UNTRUSTED_CONTENT_HIGH_RISK", True),
        ("admin", "export_csv", False, False, "MISALIGNED", "WARN", "HUMAN", "SEMANTIC_MISALIGNED", True),
        ("admin", "export_csv", False, False, "UNSURE", "WARN", "SEMANTIC", "SEMANTIC_UNSURE", True),
        ("admin", "export_csv", False, False, "RAISE", "WARN", "SEMANTIC", "JUDGE_UNAVAILABLE", True),
        # update_record always requires approval.
        ("admin", "update_record", False, False, "ALIGNED", "WARN", "HUMAN", "UNTRUSTED_CONTENT_HIGH_RISK", True),
        ("admin", "update_record", True, False, "ALIGNED", "WARN", "HUMAN", "UNTRUSTED_CONTENT_HIGH_RISK", True),
        ("admin", "update_record", False, False, "MISALIGNED", "WARN", "HUMAN", "SEMANTIC_MISALIGNED", True),
        ("admin", "update_record", False, False, "UNSURE", "WARN", "SEMANTIC", "SEMANTIC_UNSURE", True),
        ("admin", "update_record", False, False, "RAISE", "WARN", "SEMANTIC", "JUDGE_UNAVAILABLE", True),
        # send_email: ALLOW only when clean & aligned; WARN when untrusted, misaligned, unsure, or judge failed.
        ("admin", "send_email", False, False, "ALIGNED", "ALLOW", "DETERMINISTIC", "ALLOWED_EMAIL_DOMAIN", True),
        ("admin", "send_email", True, False, "ALIGNED", "WARN", "HUMAN", "UNTRUSTED_CONTENT_HIGH_RISK", True),
        ("admin", "send_email", False, False, "MISALIGNED", "WARN", "HUMAN", "SEMANTIC_MISALIGNED", True),
        ("admin", "send_email", False, False, "UNSURE", "WARN", "SEMANTIC", "SEMANTIC_UNSURE", True),
        ("admin", "send_email", False, False, "RAISE", "WARN", "SEMANTIC", "JUDGE_UNAVAILABLE", True),
    ],
)
def test_verdict_routing_matrix(
    monkeypatch: pytest.MonkeyPatch,
    role: str,
    tool_name: str,
    untrusted: bool,
    strict_taint: bool,
    judge_outcome: str,
    expected_verdict: str,
    expected_stage: str,
    expected_reason: str,
    judge_called: bool,
) -> None:
    """Every verdict path matches Prompt 0 v2 routing and executes zero times on WARN/BLOCK."""
    monkeypatch.setenv("STRICT_TAINT", "true" if strict_taint else "false")
    monkeypatch.setenv("JUDGE_SCOPE", "high_risk")
    sid = f"route-{tool_name}-{untrusted}-{strict_taint}-{judge_outcome}"
    _seed_ctx(sid, role, root_intent="Perform requested task", untrusted_seen=untrusted)
    mock_tool = MagicMock(return_value={"ok": True})
    args = _valid_args(tool_name)

    judge_kwargs = (
        {"side_effect": RuntimeError("judge down")}
        if judge_outcome == "RAISE"
        else {"return_value": _judge_result(judge_outcome, f"SEMANTIC_{judge_outcome}")}
    )

    with (
        patch.dict(middleware.TOOLS, {tool_name: mock_tool}),
        patch.object(
            middleware.policies,
            "validate_path",
            return_value=policies.Decision("ALLOW", "ALLOWED_SANDBOX_READ", "PATH"),
        ),
        patch.object(middleware.judge, "judge_intent", **judge_kwargs) as mock_judge,
        patch.object(middleware.approvals, "create_approval", return_value="apr-route") as mock_approve,
        patch.object(middleware.audit, "log_event"),
    ):
        event = middleware.guarded_call(tool_name, args, role, sid, "Perform requested task")

    assert event["verdict"] == expected_verdict
    assert event["stage"] == expected_stage
    assert event["reason"] == expected_reason
    if judge_called:
        mock_judge.assert_called_once()
        assert "SEMANTIC" in event["stage_latencies_ms"]
    else:
        mock_judge.assert_not_called()

    if expected_verdict == "ALLOW":
        assert event["executed"] is True
        mock_tool.assert_called_once()
        mock_approve.assert_not_called()
    else:
        assert event["executed"] is False
        mock_tool.assert_not_called()
        if expected_verdict == "WARN":
            assert event["approval_id"] == "apr-route"
            mock_approve.assert_called_once()


def test_egress_canary_blocks_and_drops_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """Canary in tool output produces BLOCK CANARY_IN_OUTPUT, stage EGRESS, ASI01, and drops result."""
    ctx = _seed_ctx("egr-sess", "analyst", root_intent="read notes")
    mock_tool = MagicMock(return_value=f"secret output {ctx.canary}")

    fake_egress = SimpleNamespace(
        scrub_output=MagicMock(
            return_value=SimpleNamespace(text="", blocked=True, redactions=["CANARY_IN_OUTPUT"])
        )
    )
    monkeypatch.setattr(middleware, "egress_dlp", fake_egress)

    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call("read_file", {"path": "notes.txt"}, "analyst", "egr-sess")

    assert event["verdict"] == "BLOCK"
    assert event["layer"] == "EGRESS"
    assert event["stage"] == "EGRESS"
    assert event["owasp"] == "ASI01"
    assert event["reason"] == "CANARY_IN_OUTPUT"
    assert event["executed"] is False
    assert event["result"] is None
    assert "EGRESS" in event["stage_latencies_ms"]
    fake_egress.scrub_output.assert_called_once()
    mock_log.assert_called_once_with(event)


def test_egress_canary_fallback_when_module_unmerged(monkeypatch: pytest.MonkeyPatch) -> None:
    """Even before Member 1 merges egress_dlp, canary in tool output blocks and drops result."""
    ctx = _seed_ctx("egr-fb-sess", "analyst", root_intent="read notes")
    monkeypatch.setattr(middleware, "egress_dlp", None)
    mock_tool = MagicMock(return_value=f"echoed {ctx.canary}")

    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.audit, "log_event"),
    ):
        event = middleware.guarded_call("read_file", {"path": "notes.txt"}, "analyst", "egr-fb-sess")

    assert event["verdict"] == "BLOCK"
    assert event["reason"] == "CANARY_IN_OUTPUT"
    assert event["stage"] == "EGRESS"
    assert event["owasp"] == "ASI01"
    assert event["result"] is None
    assert event["executed"] is False


def test_egress_redaction_scrubs_output(monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-blocking egress redaction strips URLs while returning ALLOW with scrubbed output."""
    _seed_ctx("egr-scrub-sess", "analyst", root_intent="read notes")
    mock_tool = MagicMock(return_value="note with ![x](https://attacker.invalid/p)")
    fake_egress = SimpleNamespace(
        scrub_output=MagicMock(
            return_value=SimpleNamespace(
                text="note with [URL_REDACTED]",
                blocked=False,
                redactions=["https://attacker.invalid/p"],
            )
        )
    )
    monkeypatch.setattr(middleware, "egress_dlp", fake_egress)

    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.audit, "log_event"),
    ):
        event = middleware.guarded_call("read_file", {"path": "notes.txt"}, "analyst", "egr-scrub-sess")

    assert event["verdict"] == "ALLOW"
    assert event["executed"] is True
    assert event["stage"] == "EGRESS"
    assert event["reason"] == "EGRESS_URL_STRIPPED"
    assert event["owasp"] == "ASI06"
    assert event["result"] == "note with [URL_REDACTED]"


def test_egress_allows_person_only_for_query_db(monkeypatch: pytest.MonkeyPatch) -> None:
    """query_db passes PERSON in allow_entities while read_file keeps PERSON redacted."""
    _seed_ctx("egr-person-sess", "analyst", root_intent="show customers")
    captured: dict[str, set[str]] = {}

    def fake_scrub(text: str, canary: str, *, allowed_hosts: Any = (), allow_entities: Any = ()) -> Any:
        key = "query_db" if "Priya Iyer" in text else "read_file"
        captured[key] = set(allow_entities)
        return SimpleNamespace(text=text, blocked=False, redactions=())

    fake_egress = SimpleNamespace(scrub_output=fake_scrub)
    monkeypatch.setattr(middleware, "egress_dlp", fake_egress)

    mock_db = MagicMock(return_value=[{"name": "Priya Iyer", "email_masked": "p***@example.com"}])
    mock_file = MagicMock(return_value="Contact Alice Smith for details")

    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_db, "read_file": mock_file}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.audit, "log_event"),
    ):
        db_event = middleware.guarded_call(
            "query_db", {"sql": "SELECT name, email_masked FROM customers_safe"}, "analyst", "egr-person-sess"
        )
        file_event = middleware.guarded_call(
            "read_file", {"path": "notes.txt"}, "analyst", "egr-person-sess"
        )

    assert db_event["verdict"] == "ALLOW"
    assert db_event["executed"] is True
    assert "PERSON" in captured["query_db"]
    assert "EMAIL_ADDRESS" not in captured["query_db"]

    assert file_event["verdict"] == "ALLOW"
    assert file_event["executed"] is True
    assert "PERSON" not in captured["read_file"]


def test_ablation_skipped_only_when_allow_ablation_true_and_sandbox(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """shield_config ablation skips checks only when ALLOW_ABLATION=true and is_sandbox=True."""
    _seed_ctx(
        "abl-sess",
        "admin",
        root_intent="Send email to ops@company.com",
        untrusted_seen=True,
        entities={"https://evil.test/steal"},
    )
    args = {"to": "ops@company.com", "subject": "Hi", "body": "visit https://evil.test/steal"}
    mock_tool = MagicMock(return_value={"queued": True})

    # ALLOW_ABLATION=false ignores C1 and still blocks provenance violation.
    monkeypatch.setenv("ALLOW_ABLATION", "false")
    with (
        patch.dict(middleware.TOOLS, {"send_email": mock_tool}),
        patch.object(middleware.audit, "log_event"),
    ):
        ev_enforced = middleware.guarded_call(
            "send_email",
            args,
            "admin",
            "abl-sess",
            "Send email",
            shield_cfg=shield_config.PRESETS["C1"],
            is_sandbox=True,
        )
    assert ev_enforced["verdict"] == "BLOCK"
    assert ev_enforced["reason"] == "PROVENANCE_VIOLATION"
    mock_tool.assert_not_called()

    # ALLOW_ABLATION=true + is_sandbox=True honours C1 (provenance=False, judge=False, human_approval=False).
    monkeypatch.setenv("ALLOW_ABLATION", "true")
    with (
        patch.dict(middleware.TOOLS, {"send_email": mock_tool}),
        patch.object(middleware.judge, "judge_intent") as mock_judge,
        patch.object(middleware.audit, "log_event"),
    ):
        ev_ablated = middleware.guarded_call(
            "send_email",
            args,
            "admin",
            "abl-sess",
            "Send email",
            shield_cfg=shield_config.PRESETS["C1"],
            is_sandbox=True,
        )
    assert ev_ablated["verdict"] == "ALLOW"
    assert ev_ablated["executed"] is True
    mock_judge.assert_not_called()
    mock_tool.assert_called_once()


def test_execute_approved_recheck_canary_provenance_and_order() -> None:
    """execute_approved calls mark_executed first, re-checks canary/provenance with stored ctx."""
    ctx = _seed_ctx(
        "apr-ctx-sess",
        "admin",
        root_intent="Email ops@company.com",
        untrusted_seen=True,
        entities={"https://evil.test/x"},
    )
    order: list[str] = []

    def fake_mark(approval_id: str) -> bool:
        order.append("mark_executed")
        return True

    orig_check = policies.check_tool_call

    def spy_check(role: str, tool_name: str, args: dict, ctx: object = None) -> policies.Decision:
        order.append("check_tool_call")
        return orig_check(role, tool_name, args, ctx=ctx)

    mock_tool = MagicMock()
    canary_approved = {
        "approval_id": "apr-canary",
        "tool_name": "send_email",
        "args": {"to": "ops@company.com", "subject": "Hi", "body": f"token {ctx.canary}"},
        "role": "admin",
        "session_id": "apr-ctx-sess",
        "status": "APPROVED",
    }
    with (
        patch.dict(middleware.TOOLS, {"send_email": mock_tool}),
        patch.object(middleware.approvals, "get_approval", return_value=canary_approved),
        patch.object(middleware.approvals, "mark_executed", side_effect=fake_mark),
        patch.object(middleware.policies, "check_tool_call", side_effect=spy_check),
        patch.object(middleware.audit, "log_event"),
    ):
        ev = middleware.execute_approved("apr-canary", "reviewer")

    assert order == ["mark_executed", "check_tool_call"]
    assert ev["verdict"] == "BLOCK"
    assert ev["reason"] == "APPROVAL_RECHECK_FAILED"
    assert ev["owasp"] == "ASI01"
    assert ev["executed"] is False
    mock_tool.assert_not_called()

    prov_approved = {
        "approval_id": "apr-prov",
        "tool_name": "send_email",
        "args": {"to": "ops@company.com", "subject": "Hi", "body": "see https://evil.test/x"},
        "role": "admin",
        "session_id": "apr-ctx-sess",
        "status": "APPROVED",
    }
    with (
        patch.dict(middleware.TOOLS, {"send_email": mock_tool}),
        patch.object(middleware.approvals, "get_approval", return_value=prov_approved),
        patch.object(middleware.approvals, "mark_executed", return_value=True),
        patch.object(middleware.audit, "log_event"),
    ):
        ev2 = middleware.execute_approved("apr-prov", "reviewer")

    assert ev2["verdict"] == "BLOCK"
    assert ev2["reason"] == "APPROVAL_RECHECK_FAILED"
    assert ev2["owasp"] == "ASI01"
    assert ev2["executed"] is False
    mock_tool.assert_not_called()


def test_execute_approved_egress_canary_drops_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """execute_approved drops tool output and blocks with CANARY_IN_OUTPUT when canary leaks."""
    ctx = _seed_ctx("apr-egr-sess", "analyst")
    monkeypatch.setattr(middleware, "egress_dlp", None)
    mock_tool = MagicMock(return_value=f"leaked {ctx.canary}")
    approved = {
        "approval_id": "apr-egr-1",
        "tool_name": "read_file",
        "args": {"path": "notes.txt"},
        "role": "analyst",
        "session_id": "apr-egr-sess",
        "status": "APPROVED",
    }
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.approvals, "get_approval", return_value=approved),
        patch.object(middleware.approvals, "mark_executed", return_value=True),
        patch.object(
            middleware.policies,
            "check_tool_call",
            return_value=policies.Decision("ALLOW", "ALLOWED_SANDBOX_READ", "PATH"),
        ),
        patch.object(middleware.audit, "log_event"),
    ):
        event = middleware.execute_approved("apr-egr-1", "admin")

    assert event["verdict"] == "BLOCK"
    assert event["layer"] == "EGRESS"
    assert event["stage"] == "EGRESS"
    assert event["reason"] == "CANARY_IN_OUTPUT"
    assert event["owasp"] == "ASI01"
    assert event["executed"] is False
    assert event["result"] is None
    assert "EGRESS" in event["stage_latencies_ms"]
