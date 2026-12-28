"""Unit tests for app/middleware.py and app/session_state.py."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from app import judge, middleware, policies, session_state, shield_config


def _allow_decision() -> policies.Decision:
    return policies.Decision(verdict="ALLOW", reason="ALLOWED_SANDBOX_READ", layer="PATH")


def _block_decision(reason: str = "PATH_OUTSIDE_SANDBOX", layer: str = "PATH") -> policies.Decision:
    return policies.Decision(verdict="BLOCK", reason=reason, layer=layer)


def _judge_result(verdict: str = "ALIGNED", reason: str = "OK") -> judge.JudgeResult:
    return judge.JudgeResult(verdict=verdict, confidence=0.95, reason=reason)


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
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_block_decision()),
        patch.object(middleware.judge, "judge_intent") as mock_judge,
        patch.object(middleware.session_state, "is_tainted", return_value=False),
        patch.object(middleware.approvals, "create_approval") as mock_approve,
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "read_file", {"path": "../../.env"}, "analyst", "s1", "read env"
        )

    assert event["verdict"] == "BLOCK"
    assert event["layer"] == "PATH"
    assert event["reason"] == "PATH_OUTSIDE_SANDBOX"
    assert event["executed"] is False
    assert event["result"] is None
    assert event["approval_id"] is None
    assert isinstance(event["latency_ms"], float)
    mock_judge.assert_not_called()
    mock_tool.assert_not_called()
    mock_approve.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_policy_allow_judge_aligned_executes_tool_once() -> None:
    """Policy ALLOW with ALIGNED judge executes the tool once and returns its result."""
    mock_tool = MagicMock(return_value="safe content")
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")),
        patch.object(middleware.session_state, "is_tainted", return_value=False),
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
    mock_tool.assert_called_once_with(path="notes.txt")
    mock_log.assert_called_once_with(event)


def test_judge_misaligned_blocks_without_running_tool() -> None:
    """MISALIGNED judge verdict blocks with SEMANTIC_MISALIGNED and never runs tool."""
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
        patch.object(middleware.session_state, "is_tainted", return_value=False),
        patch.object(middleware.audit, "log_event") as mock_log,
    ):
        event = middleware.guarded_call(
            "query_db", {"sql": "SELECT * FROM customers_safe"}, "analyst", "s1", "hi"
        )

    assert event["verdict"] == "BLOCK"
    assert event["layer"] == "JUDGE"
    assert event["reason"] == "SEMANTIC_MISALIGNED"
    assert event["executed"] is False
    assert event["result"] is None
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_judge_unsure_warns_and_creates_approval() -> None:
    """UNSURE judge returns WARN with judge reason, creates approval, and skips tool."""
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(
            middleware.judge,
            "judge_intent",
            return_value=_judge_result("UNSURE", "SEMANTIC_UNSURE"),
        ),
        patch.object(middleware.session_state, "is_tainted", return_value=False),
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
    assert event["reason"] == "SEMANTIC_UNSURE"
    assert event["approval_id"] == "apr-123"
    assert event["executed"] is False
    assert event["result"] is None
    mock_approve.assert_called_once()
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_judge_raising_warns_judge_unavailable() -> None:
    """Exception from judge_intent fails closed to WARN JUDGE_UNAVAILABLE."""
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.judge, "judge_intent", side_effect=RuntimeError("boom")),
        patch.object(middleware.session_state, "is_tainted", return_value=False),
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
    assert event["reason"] == "JUDGE_UNAVAILABLE"
    assert event["approval_id"] == "apr-999"
    assert event["executed"] is False
    assert event["result"] is None
    mock_approve.assert_called_once()
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_tainted_session_escalates_aligned_allow_to_warn() -> None:
    """A tainted session escalates ALLOW + ALIGNED to WARN TAINTED_CONTEXT."""
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")),
        patch.object(middleware.session_state, "is_tainted", return_value=True),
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
    assert event["reason"] == "TAINTED_CONTEXT"
    assert event["approval_id"] == "apr-taint"
    assert event["executed"] is False
    assert event["result"] is None
    mock_approve.assert_called_once()
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_policy_raising_blocks_policy_error() -> None:
    """Exception in policies.check_tool_call fails closed to BLOCK POLICY_ERROR."""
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
    mock_tool = MagicMock(side_effect=PermissionError("denied"))
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")),
        patch.object(middleware.session_state, "is_tainted", return_value=False),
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
    mock_tool = MagicMock(return_value="ok")
    with (
        patch.dict(middleware.TOOLS, {"read_file": mock_tool}),
        patch.object(middleware.policies, "check_tool_call", return_value=_allow_decision()),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")),
        patch.object(middleware.session_state, "is_tainted", return_value=False),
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
        patch.object(middleware.session_state, "is_tainted", return_value=False),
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
    assert event["reason"] == "APPROVAL_RECHECK_FAILED"
    assert event["executed"] is False
    assert event["approval_id"] == "apr-3"
    mock_tool.assert_not_called()
    mock_log.assert_called_once_with(event)


def test_execute_approved_success_runs_tool_once() -> None:
    """Approved item that passes recheck runs the tool once and logs APPROVED_BY_HUMAN."""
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
    assert event["reason"] == "APPROVED_BY_HUMAN"
    assert event["executed"] is True
    assert event["result"] == [{"id": 1}]
    assert event["approval_id"] == "apr-4"
    mock_tool.assert_called_once_with(sql="SELECT id FROM customers_safe LIMIT 1")
    mock_log.assert_called_once_with(event)


def test_admin_role_reaches_tool_and_does_not_skip_judge_or_taint() -> None:
    """Admin role is forwarded to the tool and still passes through judge and taint checks."""
    mock_tool = MagicMock(return_value=[{"id": 1, "email": "a@example.com"}])
    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("ALIGNED")) as mock_judge,
        patch.object(middleware.session_state, "is_tainted", return_value=False) as mock_taint,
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
    mock_taint.assert_called_once_with("admin-s1")
    mock_tool.assert_called_once_with(
        sql="SELECT id, email FROM customers_admin LIMIT 1",
        role="admin",
    )


def test_admin_blocked_by_judge_and_warned_by_taint_never_calls_tool() -> None:
    """Admin does not bypass MISALIGNED judge BLOCK or TAINTED_CONTEXT WARN."""
    mock_tool = MagicMock()
    with (
        patch.dict(middleware.TOOLS, {"query_db": mock_tool}),
        patch.object(middleware.judge, "judge_intent", return_value=_judge_result("MISALIGNED", "off")),
        patch.object(middleware.session_state, "is_tainted", return_value=False),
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
        patch.object(middleware.session_state, "is_tainted", return_value=True),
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
    """guarded_call attaches stage, owasp, and root_intent from SessionContext."""
    session_state.clear_sessions()
    session_state.create_context("evt-v2-sess", "analyst")
    session_state.set_root_intent("evt-v2-sess", "Inspect customer summary")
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
