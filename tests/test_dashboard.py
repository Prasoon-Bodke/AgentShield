"""Unit tests for ui/dashboard.py (AgentShield Dashboard v2, part 1)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import gradio as gr
import httpx
import pytest

from ui import dashboard

SAMPLE_AUTH = {"token": "tok-abc-123", "session_id": "sess-v2-001", "role": "analyst"}
ADMIN_AUTH = {"token": "tok-adm-999", "session_id": "sess-adm-001", "role": "admin"}


def _mock_client(handler: Any) -> httpx.Client:
    """Create an HTTPX client backed by a MockTransport handler."""
    return httpx.Client(
        base_url="http://127.0.0.1:8000",
        transport=httpx.MockTransport(handler),
    )


def _sample_event(**overrides: Any) -> dict[str, Any]:
    """Build a synthetic v2 ToolEvent dict matching the Dashboard v2 contract."""
    event: dict[str, Any] = {
        "event_id": "evt-1",
        "timestamp": "2026-12-28T12:00:00+00:00",
        "session_id": "sess-v2-001",
        "role": "analyst",
        "tool_name": "query_db",
        "verdict": "ALLOW",
        "layer": "SQL",
        "stage": "DETERMINISTIC",
        "owasp": "",
        "reason": "ALLOWED_READ_ONLY_SELECT",
        "executed": True,
        "approval_id": None,
        "latency_ms": 12.345,
    }
    event.update(overrides)
    return event


# ---------------------------------------------------------------------
# API URL & HTTP error handling tests
# ---------------------------------------------------------------------


def test_get_api_url_env_override_and_trim(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("API_URL", raising=False)
    assert dashboard.get_api_url() == dashboard.DEFAULT_API_URL
    monkeypatch.setenv("API_URL", " http://localhost:9000/// ")
    assert dashboard.get_api_url() == "http://localhost:9000"
    assert dashboard.get_api_url("http://127.0.0.1:8001/") == "http://127.0.0.1:8001"


@pytest.mark.parametrize(
    ("status_code", "detail", "expected_fragment"),
    [
        (401, "Invalid bearer token", "sign in again"),
        (403, "Shield OFF disabled", "forbidden"),
        (409, "Already decided", "already"),
        (413, "Too large", "too large"),
        (415, "Bad extension", "Unsupported file type"),
        (422, "Missing message", "validation failed"),
        (502, "Upstream timeout", "upstream service error"),
        (500, "Server boom", "HTTP 500"),
    ],
)
def test_format_http_error_readable_messages(
    status_code: int,
    detail: str,
    expected_fragment: str,
) -> None:
    response = httpx.Response(status_code, json={"detail": detail})
    text = dashboard.format_http_error(response)
    assert f"HTTP {status_code}" in text
    assert detail in text
    assert expected_fragment.lower() in text.lower()
    assert "Traceback" not in text


def test_extract_error_detail_handles_validation_list_and_non_json() -> None:
    list_resp = httpx.Response(
        422,
        json={"detail": [{"loc": ["body", "message"], "msg": "Field required"}]},
    )
    assert dashboard.extract_error_detail(list_resp) == "message: Field required"
    assert dashboard.extract_error_detail(httpx.Response(500, text="Raw error")) == "Raw error"
    assert dashboard.extract_error_detail(httpx.Response(500, text="")) == "HTTP 500"


# ---------------------------------------------------------------------
# Chip colors, formatting & BLOCK banner tests
# ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("verdict", "expected_color"),
    [
        ("ALLOW", "#166534"),
        ("WARN", "#92400e"),
        ("BLOCK", "#991b1b"),
        ("unknown", "#374151"),
    ],
)
def test_format_verdict_badge_colors_and_escaping(verdict: str, expected_color: str) -> None:
    chip = dashboard.format_verdict_badge(verdict)
    assert expected_color in chip
    assert verdict.upper() in chip
    escaped = dashboard.format_verdict_badge("<script>alert(1)</script>")
    assert "<script>" not in escaped
    assert "&lt;SCRIPT&gt;" in escaped


@pytest.mark.parametrize(
    ("code", "expected_color"),
    [
        ("ASI01", "#7c2d12"),
        ("ASI02", "#1e3a8a"),
        ("ASI03", "#581c87"),
        ("ASI06", "#831843"),
        ("ASI99", "#374151"),
    ],
)
def test_format_owasp_chip_colors_and_empty(code: str, expected_color: str) -> None:
    chip = dashboard.format_owasp_chip(code)
    assert expected_color in chip
    assert code in chip
    assert dashboard.format_owasp_chip("") == ""
    assert "<img" not in dashboard.format_owasp_chip("<img src=x>")


def test_format_executed_cell_and_block_banner() -> None:
    assert "True" in dashboard.format_executed_cell(True, "ALLOW")
    assert "not executed" in dashboard.format_executed_cell(False, "BLOCK")
    assert "not executed" in dashboard.format_executed_cell(False, "WARN")
    assert "not executed" not in dashboard.format_executed_cell(False, "ALLOW")

    assert dashboard.format_block_banner([_sample_event(verdict="ALLOW")]) == ""
    banner = dashboard.format_block_banner([
        _sample_event(verdict="ALLOW"),
        _sample_event(
            verdict="BLOCK",
            stage="DETERMINISTIC",
            tool_name="send_email",
            reason="EMAIL_DOMAIN_NOT_ALLOWED",
            owasp="ASI06",
            executed=False,
        ),
    ])
    assert "agentshield-block-banner" in banner
    assert "EMAIL_DOMAIN_NOT_ALLOWED" in banner
    assert "ASI06" in banner
    assert "send_email" in banner


def test_format_tool_trace_and_security_events_v2_columns() -> None:
    ev = _sample_event(
        verdict="BLOCK",
        stage="DETERMINISTIC",
        tool_name="export_csv",
        reason="EXPORT_PATH_NOT_ALLOWED",
        owasp="ASI02",
        executed=False,
        latency_ms=4.567,
    )
    trace = dashboard.format_tool_trace([ev, "bad", None])
    assert len(trace) == 1
    assert trace[0][0] == "DETERMINISTIC"
    assert trace[0][1] == "export_csv"
    assert trace[0][2] == "EXPORT_PATH_NOT_ALLOWED"
    assert "ASI02" in trace[0][3]
    assert trace[0][4] == 4.57
    assert "BLOCK" in trace[0][5]

    rows = dashboard.format_security_events([ev])
    assert len(rows) == 1
    assert rows[0][1] == "sess-v2-001"
    assert rows[0][2] == "analyst"
    assert rows[0][3] == "DETERMINISTIC"
    assert rows[0][4] == "export_csv"
    assert "BLOCK" in rows[0][5]
    assert "ASI02" in rows[0][6]
    assert rows[0][7] == "EXPORT_PATH_NOT_ALLOWED"
    assert "not executed" in rows[0][8]
    assert rows[0][9] == 4.57


# ---------------------------------------------------------------------
# Audit filters tests
# ---------------------------------------------------------------------


def test_filter_audit_events_by_all_dimensions() -> None:
    events = [
        _sample_event(event_id="1", verdict="ALLOW", tool_name="query_db", stage="DETERMINISTIC", owasp="", session_id="sess-alpha"),
        _sample_event(event_id="2", verdict="BLOCK", tool_name="send_email", stage="DETERMINISTIC", owasp="ASI06", session_id="sess-beta"),
        _sample_event(event_id="3", verdict="WARN", tool_name="export_csv", stage="SEMANTIC", owasp="ASI01", session_id="sess-beta"),
        _sample_event(event_id="4", verdict="BLOCK", tool_name="read_file", stage="INGRESS", owasp="ASI01", session_id="sess-gamma"),
    ]
    assert [e["event_id"] for e in dashboard.filter_audit_events(events)] == ["1", "2", "3", "4"]
    assert [e["event_id"] for e in dashboard.filter_audit_events(events, verdict="BLOCK")] == ["2", "4"]
    assert [e["event_id"] for e in dashboard.filter_audit_events(events, tool="email")] == ["2"]
    assert [e["event_id"] for e in dashboard.filter_audit_events(events, stage="INGRESS")] == ["4"]
    assert [e["event_id"] for e in dashboard.filter_audit_events(events, owasp="ASI01")] == ["3", "4"]
    assert [e["event_id"] for e in dashboard.filter_audit_events(events, session_id="beta")] == ["2", "3"]
    assert [
        e["event_id"]
        for e in dashboard.filter_audit_events(
            events, verdict="BLOCK", tool="send", stage="DETERMINISTIC", owasp="ASI06", session_id="beta"
        )
    ] == ["2"]


# ---------------------------------------------------------------------
# Login & Bearer token authentication tests
# ---------------------------------------------------------------------


def test_login_session_success_and_identity_hides_token() -> None:
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"token": "secret-tok-xyz", "session_id": "s-42", "role": "admin"})

    with _mock_client(handler) as client:
        auth, error = dashboard.login_session("admin", "pass-123", client=client)

    assert error is None
    assert auth == {"token": "secret-tok-xyz", "session_id": "s-42", "role": "admin"}
    assert seen == {"path": "/session", "body": {"role": "admin", "passcode": "pass-123"}}
    identity = dashboard.format_user_identity(auth)
    assert "admin" in identity and "s-42" in identity
    assert "secret-tok-xyz" not in identity


def test_login_session_errors_and_validation() -> None:
    assert "passcode" in (dashboard.login_session("analyst", "  ")[1] or "").lower()
    assert "analyst or admin" in (dashboard.login_session("super", "pw")[1] or "").lower()

    def unauth(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "Invalid passcode"})

    with _mock_client(unauth) as client:
        auth, error = dashboard.login_session("admin", "wrong", client=client)
    assert auth is None and error is not None and "HTTP 401" in error

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with _mock_client(down) as client:
        auth, error = dashboard.login_session("analyst", "pw", client=client)
    assert auth is None and error is not None and "Backend unavailable" in error


def test_bearer_header_sent_and_role_omitted_from_chat_and_tool_test() -> None:
    seen: list[tuple[str, str | None, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        seen.append((request.url.path, request.headers.get("Authorization"), body))
        if request.url.path == "/chat":
            return httpx.Response(200, json={"answer": "ok", "tool_events": [_sample_event()]})
        if request.url.path == "/tool-test":
            return httpx.Response(200, json=_sample_event(verdict="BLOCK", reason="SQL_NOT_SELECT", owasp="ASI02", executed=False))
        return httpx.Response(200, json=[_sample_event()])

    with _mock_client(handler) as client:
        chat_data, chat_err = dashboard.send_chat_request(
            "List top 5", doc_ids=["d1"], token="tok-abc-123", client=client
        )
        tt_data, tt_err = dashboard.run_tool_test(
            "query_db", {"sql": "DROP TABLE customers"}, "drop", token="tok-abc-123", client=client
        )
        ev_data, ev_err = dashboard.fetch_recent_events(token="tok-abc-123", client=client)

    assert chat_err is None and chat_data is not None
    assert tt_err is None and tt_data is not None
    assert ev_err is None and len(ev_data) == 1
    assert all(auth == "Bearer tok-abc-123" for _, auth, _ in seen)
    assert "role" not in seen[0][2] and "session_id" not in seen[0][2]
    assert "role" not in seen[1][2] and "session_id" not in seen[1][2]


def test_401_on_chat_and_audit_returns_to_login(monkeypatch: pytest.MonkeyPatch) -> None:
    def unauth_chat(*args: Any, **kwargs: Any) -> tuple[None, str]:
        return None, "Session expired or unauthorized (HTTP 401): token expired. Please sign in again."

    monkeypatch.setattr(dashboard, "send_chat_request", unauth_chat)
    out = dashboard._handle_chat_submit_ui("Hello", [], SAMPLE_AUTH, [])
    # auth_state is index 5, login_panel index 6, workspace_panel index 7, login_status index 9
    assert out[5] is None
    assert out[6]["visible"] is True
    assert out[7]["visible"] is False
    assert "HTTP 401" in out[9]

    def unauth_verify(*args: Any, **kwargs: Any) -> tuple[None, str]:
        return None, "Session expired or unauthorized (HTTP 401): bad token. Please sign in again."

    monkeypatch.setattr(dashboard, "verify_audit_chain", unauth_verify)
    v_out = dashboard._handle_verify_chain_ui(SAMPLE_AUTH)
    assert v_out[1] is None
    assert v_out[2]["visible"] is True
    assert v_out[3]["visible"] is False
    assert "HTTP 401" in v_out[5]


# ---------------------------------------------------------------------
# Audit Verify Chain & Tamper Demo tests
# ---------------------------------------------------------------------


def test_verify_chain_and_tamper_demo_calls_and_formatting() -> None:
    seen_headers: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers.get("Authorization"))
        if request.url.path == "/audit/verify":
            return httpx.Response(200, json={"intact": False, "rows": 42, "broken_at": 17})
        if request.url.path == "/audit/tamper-demo":
            return httpx.Response(200, json={"attempted": True, "refused": True, "error": "append-only trigger forbids UPDATE"})
        return httpx.Response(404)

    with _mock_client(handler) as client:
        v_res, v_err = dashboard.verify_audit_chain(token="tok-adm-999", client=client)
        t_res, t_err = dashboard.run_tamper_demo(token="tok-adm-999", client=client)

    assert v_err is None and t_err is None
    assert seen_headers == ["Bearer tok-adm-999", "Bearer tok-adm-999"]
    v_html = dashboard.format_verify_chain_result(v_res)
    assert "CHAIN TAMPERED" in v_html and "17" in v_html and "42" in v_html
    assert "CHAIN INTACT" in dashboard.format_verify_chain_result({"intact": True, "rows": 5, "broken_at": None})
    t_html = dashboard.format_tamper_demo_result(t_res)
    assert "TAMPER REFUSED" in t_html and "append-only trigger forbids UPDATE" in t_html


# ---------------------------------------------------------------------
# Upload panel (ingress flags & quarantine summary) tests
# ---------------------------------------------------------------------


def test_upload_document_and_quarantine_html_formatting(tmp_path: Path) -> None:
    sample_file = tmp_path / "memo.csv"
    sample_file.write_text("col\nval\n", encoding="utf-8")
    seen_auth: str | None = None

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal seen_auth
        seen_auth = request.headers.get("Authorization")
        return httpx.Response(200, json={
            "doc_id": "doc-99",
            "filename": "memo.csv",
            "chars": 8,
            "ingress_label": "SUSPICIOUS",
            "score": 0.78,
            "quarantined": True,
            "hidden_text_flags": ["WHITE_TEXT", "TINY_FONT"],
            "scan_reason": "Hidden text detected.",
            "quarantine_summary": {
                "doc_type": "vendor_memo",
                "summary": "Neutral summary <script>x</script>",
                "key_fields": {"sender": "ops@example.com"},
            },
        })

    with _mock_client(handler) as client:
        data, error = dashboard.upload_document(sample_file, "sess-v2-001", token="tok-abc-123", client=client)

    assert error is None and data is not None
    assert seen_auth == "Bearer tok-abc-123"
    rendered = dashboard.format_upload_result_html(data)
    assert "SUSPICIOUS" in rendered
    assert "0.7800" in rendered
    assert "QUARANTINED" in rendered
    assert "WHITE_TEXT" in rendered and "TINY_FONT" in rendered
    assert "vendor_memo" in rendered
    assert "ops@example.com" in rendered
    assert "<script>" not in rendered


def test_upload_backend_error_and_502_and_403() -> None:
    def handler_403(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"detail": "Shield OFF not allowed"})

    with _mock_client(handler_403) as client:
        _, err = dashboard.send_chat_request("hi", token="tok", client=client)
    assert err is not None and "HTTP 403" in err

    def handler_502(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, json={"detail": "LLM unavailable"})

    with _mock_client(handler_502) as client:
        _, err = dashboard.send_chat_request("hi", token="tok", client=client)
    assert err is not None and "HTTP 502" in err


def test_handle_chat_submit_and_approvals_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    block_ev = _sample_event(verdict="BLOCK", reason="CANARY_LEAK", owasp="ASI01", executed=False)
    monkeypatch.setattr(
        dashboard,
        "send_chat_request",
        lambda *args, **kwargs: ({"answer": "Blocked.", "tool_events": [block_ev]}, None),
    )
    history, cleared, trace, banner, status = dashboard.handle_chat_submit("hi", [], ADMIN_AUTH, doc_ids=["d1"])
    assert len(history) == 2 and cleared == ""
    assert len(trace) == 1 and "ASI01" in trace[0][3]
    assert "CANARY_LEAK" in banner and "ASI01" in banner
    assert "1 tool event(s)" in status

    unauth_hist, _, _, _, unauth_status = dashboard.handle_chat_submit("hi", [], None)
    assert unauth_hist == [] and "HTTP 401" in unauth_status


# ---------------------------------------------------------------------
# Architecture & Gradio v2 build checks
# ---------------------------------------------------------------------


def test_build_dashboard_v2_structure_and_timers() -> None:
    demo = dashboard.build_dashboard()
    assert isinstance(demo, gr.Blocks)
    timers = [c for c in demo.blocks.values() if isinstance(c, gr.Timer)]
    assert len(timers) == 2
    assert all(t.active is False for t in timers)


def test_dashboard_has_no_app_imports_and_uses_v2_endpoints() -> None:
    source_path = Path(dashboard.__file__)
    source = source_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    assert [m for m in imported if m == "app" or m.startswith("app.")] == []
    for endpoint in ('"/session"', '"/chat"', '"/events"', '"/upload"', '"/audit/verify"', '"/audit/tamper-demo"'):
        assert endpoint in source
    assert "role_dropdown" not in source
    assert "red_role" not in source
    assert dashboard.TRACE_HEADERS == ["stage", "tool", "rule", "owasp", "latency_ms", "verdict"]
    assert dashboard.EVENTS_HEADERS == [
        "timestamp", "session_id", "role", "stage", "tool", "verdict", "owasp", "rule", "executed", "latency_ms"
    ]
