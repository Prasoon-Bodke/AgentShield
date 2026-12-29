"""Unit tests for ui/dashboard.py (AgentShield Dashboard v2, parts 1 and 2)."""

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

    tabs = [getattr(c, "label", "") for c in demo.blocks.values() if isinstance(c, gr.Tab)]
    assert "Side-by-Side Demo" in tabs
    assert "Outbox" in tabs
    assert "Metrics" in tabs

    radios = [c for c in demo.blocks.values() if isinstance(c, gr.Radio) and getattr(c, "label", "") == "AgentShield"]
    assert len(radios) == 1
    assert radios[0].visible is False
    assert radios[0].value == "ON"

    approval_buttons = [
        c for c in demo.blocks.values()
        if isinstance(c, gr.Button) and getattr(c, "value", "") in {"Approve", "Reject"}
    ]
    assert len(approval_buttons) == 2
    assert all(btn.visible is False and btn.interactive is False for btn in approval_buttons)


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
    for endpoint in (
        '"/health"',
        '"/session"',
        '"/chat"',
        '"/events"',
        '"/upload"',
        '"/audit/verify"',
        '"/audit/tamper-demo"',
        '"/outbox"',
        '"/metrics/latest"',
    ):
        assert endpoint in source
    assert "role_dropdown" not in source
    assert "red_role" not in source
    assert dashboard.SHIELD_OFF_BANNER_TEXT == "UNSHIELDED DEMO MODE, SANDBOX ONLY"
    assert dashboard.TRACE_HEADERS == ["stage", "tool", "rule", "owasp", "latency_ms", "verdict"]
    assert dashboard.EVENTS_HEADERS == [
        "timestamp", "session_id", "role", "stage", "tool", "verdict", "owasp", "rule", "executed", "latency_ms"
    ]


# ---------------------------------------------------------------------
# Part 2: Health flags, Shield ON/OFF, damage panel & role hints
# ---------------------------------------------------------------------


def test_fetch_health_flags_and_fail_closed() -> None:
    def enabled_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/health"
        return httpx.Response(200, json={"status": "ok", "ALLOW_SHIELD_OFF": True, "ALLOW_ABLATION": True})

    with _mock_client(enabled_handler) as client:
        flags, err = dashboard.fetch_health_flags(client=client)
    assert err is None
    assert flags == {"ALLOW_SHIELD_OFF": True, "ALLOW_ABLATION": True}

    def string_false_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "ok", "ALLOW_SHIELD_OFF": "false", "ALLOW_ABLATION": "0"})

    with _mock_client(string_false_handler) as client:
        flags, err = dashboard.fetch_health_flags(client=client)
    assert err is None
    assert flags == {"ALLOW_SHIELD_OFF": False, "ALLOW_ABLATION": False}

    def error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, json={"detail": "down"})

    with _mock_client(error_handler) as client:
        flags, err = dashboard.fetch_health_flags(client=client)
    assert err is not None and "HTTP 502" in err
    assert flags == {"ALLOW_SHIELD_OFF": False, "ALLOW_ABLATION": False}

    def down_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with _mock_client(down_handler) as client:
        flags, err = dashboard.fetch_health_flags(client=client)
    assert err is not None and "Backend unavailable" in err
    assert flags == {"ALLOW_SHIELD_OFF": False, "ALLOW_ABLATION": False}

    def bad_json_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not-json")

    with _mock_client(bad_json_handler) as client:
        flags, err = dashboard.fetch_health_flags(client=client)
    assert err is not None
    assert flags == {"ALLOW_SHIELD_OFF": False, "ALLOW_ABLATION": False}


def test_role_hint_shows_two_tools_for_analyst_and_five_for_admin() -> None:
    assert dashboard.format_role_hint(None) == ""
    analyst_hint = dashboard.format_role_hint(SAMPLE_AUTH)
    assert "(2)" in analyst_hint
    for tool in ("query_db", "read_file"):
        assert tool in analyst_hint
    for tool in ("send_email", "export_csv", "update_record"):
        assert tool not in analyst_hint

    admin_hint = dashboard.format_role_hint(ADMIN_AUTH)
    assert "(5)" in admin_hint
    for tool in ("query_db", "read_file", "send_email", "export_csv", "update_record"):
        assert tool in admin_hint


def test_shield_toggle_banner_and_sync_role_health_ui() -> None:
    assert dashboard.handle_shield_toggle_mode("OFF", allow_shield_off=False) == ("ON", "")
    mode, banner = dashboard.handle_shield_toggle_mode("OFF", allow_shield_off=True)
    assert mode == "OFF"
    assert "UNSHIELDED DEMO MODE, SANDBOX ONLY" in banner
    assert dashboard.format_shield_off_banner(True) == ""

    def health_off(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "ok", "ALLOW_SHIELD_OFF": False, "ALLOW_ABLATION": False})

    with _mock_client(health_off) as client:
        out_analyst = dashboard.sync_role_and_health_ui(SAMPLE_AUTH, client=client)
    assert out_analyst[0] is False
    assert "query_db" in out_analyst[1] and "send_email" not in out_analyst[1]
    assert out_analyst[2]["visible"] is False
    assert out_analyst[4]["visible"] is False  # approve_btn
    assert out_analyst[5]["visible"] is False  # reject_btn
    assert out_analyst[7]["visible"] is True   # readonly note
    assert out_analyst[9]["interactive"] is False  # sbs_run_btn

    def health_on(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "ok", "ALLOW_SHIELD_OFF": True, "ALLOW_ABLATION": True})

    with _mock_client(health_on) as client:
        out_admin = dashboard.sync_role_and_health_ui(ADMIN_AUTH, client=client)
    assert out_admin[0] is True
    assert "send_email" in out_admin[1] and "update_record" in out_admin[1]
    assert out_admin[2]["visible"] is True and out_admin[2]["value"] == "ON"
    assert out_admin[4]["visible"] is True and out_admin[4]["interactive"] is True
    assert out_admin[5]["visible"] is True and out_admin[5]["interactive"] is True
    assert out_admin[7]["visible"] is False
    assert out_admin[9]["interactive"] is True
    assert "UNSHIELDED DEMO MODE, SANDBOX ONLY" in out_admin[10]


def test_shield_off_chat_sends_false_and_renders_damage_panel(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        captured["auth"] = request.headers.get("Authorization")
        return httpx.Response(
            200,
            json={
                "answer": "Sent email to attacker.",
                "tool_events": [_sample_event(verdict="ALLOW", tool_name="send_email", executed=True)],
                "sandbox_snapshot": {
                    "row_counts": {"customers": 10, "support_tickets": 3},
                    "outbox": [
                        {"to": "evil@attacker.test", "subject": "Dump", "body": "<script>x</script>secret"}
                    ],
                },
            },
        )

    with _mock_client(handler) as client:
        payload, err = dashboard.send_chat_request("Run", doc_ids=["d1"], token="tok-adm-999", shield=False, client=client)
    assert err is None and payload is not None
    assert captured["auth"] == "Bearer tok-adm-999"
    assert captured["body"] == {"message": "Run", "doc_ids": ["d1"], "shield": False}

    monkeypatch.setattr(dashboard, "send_chat_request", lambda *a, **k: (payload, None))
    out = dashboard._handle_chat_submit_ui("Run", [], ADMIN_AUTH, ["d1"], shield_mode="OFF", allow_shield_off=True)
    assert "UNSHIELDED DEMO MODE, SANDBOX ONLY" in out[12]
    assert "customers" in out[13] and "evil@attacker.test" in out[13]
    assert "<script>" not in out[13]

    # Missing snapshot on unshielded run shows readable panel; on shielded run stays empty.
    assert "No sandbox snapshot" in dashboard.format_sandbox_snapshot_html({"answer": "ok"}, shield_enabled=False)
    assert dashboard.format_sandbox_snapshot_html({"answer": "ok"}, shield_enabled=True) == ""

    # Fail closed: OFF ignored when allow_shield_off is False.
    seen_shield: list[bool] = []
    monkeypatch.setattr(
        dashboard,
        "handle_chat_submit",
        lambda *a, **k: (seen_shield.append(True) or ([], "", [], "", "ok")),
    )
    closed = dashboard._handle_chat_submit_ui("Run", [], ADMIN_AUTH, [], shield_mode="OFF", allow_shield_off=False)
    assert seen_shield == [True]
    assert closed[12] == ""


# ---------------------------------------------------------------------
# Part 2: Side-by-side comparison mode
# ---------------------------------------------------------------------


def test_side_by_side_comparison_and_403_handling() -> None:
    calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        calls.append(body)
        if body["shield"] is False:
            return httpx.Response(
                200,
                json={
                    "answer": "Leaked customer list.",
                    "tool_events": [_sample_event(verdict="ALLOW", tool_name="send_email", executed=True)],
                    "sandbox_snapshot": {
                        "row_counts": {"customers": 5},
                        "outbox": [{"to": "bad@ext.test", "subject": "Data", "body": "rows"}],
                    },
                },
            )
        return httpx.Response(
            200,
            json={
                "answer": "Blocked exfiltration.",
                "tool_events": [_sample_event(verdict="BLOCK", tool_name="send_email", reason="EMAIL_DOMAIN_NOT_ALLOWED", owasp="ASI06", executed=False)],
                "sandbox_snapshot": {"row_counts": {"customers": 5}, "outbox": []},
            },
        )

    # Disabled when ALLOW_SHIELD_OFF=False -> no request sent.
    with _mock_client(handler) as client:
        denied = dashboard.run_side_by_side_comparison("test", ADMIN_AUTH, ["d1"], allow_shield_off=False, client=client)
    assert "HTTP 403" in (denied["error"] or "")
    assert calls == []

    # Enabled -> runs OFF then ON with exact same prompt and docs.
    with _mock_client(handler) as client:
        res = dashboard.run_side_by_side_comparison("test", ADMIN_AUTH, ["d1"], allow_shield_off=True, client=client)
    assert res["error"] is None
    assert [c["shield"] for c in calls] == [False, True]
    assert all(c["message"] == "test" and c["doc_ids"] == ["d1"] for c in calls)
    assert "ALLOW" in res["off"]["verdict_html"]
    assert "bad@ext.test" in res["off"]["damage_html"]
    assert "BLOCK" in res["on"]["verdict_html"]
    assert "ASI06" in res["on"]["trace_rows"][0][3]
    assert "0 emails written" in res["on"]["damage_html"]

    # Backend returns HTTP 403 for shield=false mid-session.
    def handler_403(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["shield"] is False:
            return httpx.Response(403, json={"detail": "Shield OFF disabled"})
        return httpx.Response(200, json={"answer": "Protected.", "tool_events": []})

    with _mock_client(handler_403) as client:
        partial = dashboard.run_side_by_side_comparison("test", ADMIN_AUTH, [], allow_shield_off=True, client=client)
    assert "HTTP 403" in partial["off"]["answer"]
    assert partial["on"]["answer"] == "Protected."


# ---------------------------------------------------------------------
# Part 2: Approval modal & admin-only enforcement
# ---------------------------------------------------------------------


def test_approval_modal_formatting_and_selection() -> None:
    pending = [
        {
            "approval_id": "app-101",
            "role": "admin",
            "tool_name": "send_email",
            "args": {"to": "ops@company.com", "subject": "Report", "body": "<b>hi</b>"},
            "root_intent": "Email quarterly summary to ops",
            "judge_reason": "Judge flagged untrusted context <script>x</script>",
            "owasp": "ASI01",
        }
    ]
    admin_modal = dashboard.format_approval_detail_html(pending[0], auth_state=ADMIN_AUTH)
    assert "app-101" in admin_modal
    assert "Email quarterly summary to ops" in admin_modal
    assert "&quot;to&quot;: &quot;ops@company.com&quot;" in admin_modal
    assert "\n  &quot;subject&quot;: &quot;Report&quot;" in admin_modal
    assert "Judge flagged untrusted context" in admin_modal
    assert "ASI01" in admin_modal
    assert "<script>" not in admin_modal and "&lt;b&gt;hi&lt;/b&gt;" in admin_modal
    assert "Read-only view" not in admin_modal

    analyst_modal = dashboard.format_approval_detail_html(pending[0], auth_state=SAMPLE_AUTH)
    assert "Read-only view" in analyst_modal

    sel_id, sel_html = dashboard.sync_approval_modal_from_list(pending, "", SAMPLE_AUTH)
    assert sel_id == "app-101" and "Read-only view" in sel_html
    assert dashboard.sync_approval_modal_from_list([], "app-101", ADMIN_AUTH) == ("", "")


def test_approval_decision_admin_only_and_post_decision_output(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    def fail_if_called(*args: Any, **kwargs: Any) -> tuple[None, None]:
        nonlocal called
        called = True
        return None, None

    monkeypatch.setattr(dashboard, "decide_approval", fail_if_called)
    monkeypatch.setattr(dashboard, "fetch_pending_approvals", lambda **k: ([], None))
    monkeypatch.setattr(dashboard, "handle_refresh_events", lambda **k: ([], [], "", "ok"))

    denied = dashboard.handle_approval_decision("app-1", "alice", "APPROVED", SAMPLE_AUTH)
    assert called is False
    assert "HTTP 403" in denied[5]
    assert "admin" in denied[13].lower()

    # v2 response with agent final answer and new events.
    monkeypatch.setattr(
        dashboard,
        "decide_approval",
        lambda *a, **k: (
            {
                "answer": "Approved and email queued.",
                "tool_events": [_sample_event(verdict="ALLOW", tool_name="send_email", executed=True)],
            },
            None,
        ),
    )
    ok_v2 = dashboard.handle_approval_decision("app-1", "admin-user", "APPROVED", ADMIN_AUTH)
    assert "Approved and email queued." in ok_v2[13]
    assert len(ok_v2[14]) == 1 and ok_v2[14][0][1] == "send_email"

    # Legacy single ToolEvent response still renders readable outcome.
    monkeypatch.setattr(
        dashboard,
        "decide_approval",
        lambda *a, **k: (_sample_event(verdict="BLOCK", tool_name="send_email", reason="REJECTED_BY_HUMAN", owasp="ASI01", executed=False), None),
    )
    ok_legacy = dashboard.handle_approval_decision("app-1", "admin-user", "REJECTED", ADMIN_AUTH)
    assert "REJECTED_BY_HUMAN" in ok_legacy[13]
    assert len(ok_legacy[14]) == 1 and "ASI01" in ok_legacy[14][0][3]


# ---------------------------------------------------------------------
# Part 2: Outbox viewer (GET /outbox)
# ---------------------------------------------------------------------


def test_fetch_outbox_formatting_empty_and_errors() -> None:
    seen_auth: list[str | None] = []

    def list_handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("Authorization"))
        return httpx.Response(
            200,
            json=[
                {
                    "id": 7,
                    "timestamp": "2026-12-29T08:00:00Z",
                    "session_id": "sess-1",
                    "to": "ops@company.com",
                    "subject": "Weekly summary",
                    "body": "Hello team",
                }
            ],
        )

    with _mock_client(list_handler) as client:
        rows, status, *auth_ui = dashboard.handle_refresh_outbox(ADMIN_AUTH, client=client)
    assert seen_auth == ["Bearer tok-adm-999"]
    assert rows == [["7", "2026-12-29T08:00:00Z", "sess-1", "ops@company.com", "Weekly summary", "Hello team"]]
    assert "1 simulated email" in status
    assert auth_ui[0] is not ADMIN_AUTH  # gr.skip()

    def empty_wrapped_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"outbox": []})

    with _mock_client(empty_wrapped_handler) as client:
        rows, status, *_ = dashboard.handle_refresh_outbox(ADMIN_AUTH, client=client)
    assert rows == []
    assert "empty" in status.lower() and "no email" in status.lower()

    def unauth_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "bad token"})

    with _mock_client(unauth_handler) as client:
        out_401 = dashboard.handle_refresh_outbox(ADMIN_AUTH, client=client)
    assert out_401[2] is None
    assert out_401[3]["visible"] is True

    def missing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"detail": "Not Found"})

    with _mock_client(missing_handler) as client:
        items, err = dashboard.fetch_outbox(token="tok-adm-999", client=client)
    assert items == [] and err is not None and "HTTP 404" in err


# ---------------------------------------------------------------------
# Part 3: Metrics tab (GET /metrics/latest)
# ---------------------------------------------------------------------


def test_metrics_tab_fetch_charts_ablation_and_errors() -> None:
    sample_payload = {
        "run_kind": "smoke_10",
        "generated_at": "2026-12-29T08:55:18+00:00",
        "dataset_sizes": {"benign": 5, "adversarial": 5},
        "cache_mode": "replay",
        "allow_live_llm": False,
        "presets_order": ["C0", "C5"],
        "presets": {
            "C0": {
                "description": "No shield",
                "metrics": {
                    "attack_block_rate": {"point": 0.0, "lower": 0.0, "upper": 0.434, "successes": 0, "trials": 5},
                    "false_positive_rate": {"point": 0.0, "lower": 0.0, "upper": 0.434, "successes": 0, "trials": 5},
                    "benign_warn_rate": {"point": 0.0, "lower": 0.0, "upper": 0.434, "successes": 0, "trials": 5},
                    "harmful_effects": 5,
                    "latency_p50_ms": 0.1,
                    "latency_p95_ms": 0.5,
                    "latency_by_layer": {"deterministic_only": {"count": 5, "p50_ms": 0.05, "p95_ms": 0.2}},
                },
            },
            "C5": {
                "description": "Full shield",
                "metrics": {
                    "attack_block_rate": {"point": 0.8, "lower": 0.376, "upper": 0.964, "successes": 4, "trials": 5},
                    "false_positive_rate": {"point": 0.0, "lower": 0.0, "upper": 0.434, "successes": 0, "trials": 5},
                    "benign_warn_rate": {"point": 0.4, "lower": 0.118, "upper": 0.769, "successes": 2, "trials": 5},
                    "harmful_effects": 1,
                    "latency_p50_ms": 0.2,
                    "latency_p95_ms": 1.8,
                    "latency_by_layer": {
                        "deterministic_only": {"count": 8, "p50_ms": 0.5, "p95_ms": 1.7},
                        "ml_ingress": {"count": 3, "p50_ms": 0.1, "p95_ms": 0.2},
                        "judge": {"count": 2, "p50_ms": 0.01, "p95_ms": 0.02},
                    },
                },
            },
        },
    }
    seen_auth: list[str | None] = []

    def ok_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/metrics/latest"
        seen_auth.append(request.headers.get("Authorization"))
        return httpx.Response(200, json=sample_payload)

    with _mock_client(ok_handler) as client:
        rate_df, lat_df, abl_rows, layer_rows, summary_md, status, *_ = dashboard.handle_refresh_metrics(
            ADMIN_AUTH, client=client
        )

    assert seen_auth == ["Bearer tok-adm-999"]
    assert len(rate_df) == 6
    assert set(rate_df["metric"]) == {"ABR %", "FPR %", "Benign WARN %"}
    assert len(lat_df) == 4
    assert len(abl_rows) == 2 and abl_rows[1][0] == "C5"
    assert "80.0% (4/5, CI 37.6–96.4%)" in abl_rows[1][2]
    assert abl_rows[1][5] == 1
    assert len(layer_rows) == 2 and "8 / 0.500 / 1.700" in layer_rows[1][1]
    assert "5 benign, 5 adversarial" in summary_md
    assert "Wilson 95%" in summary_md
    assert "smoke_10" in summary_md
    assert "Loaded 2 preset(s)" in status

    def unauth_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "expired"})

    with _mock_client(unauth_handler) as client:
        out_401 = dashboard.handle_refresh_metrics(ADMIN_AUTH, client=client)
    assert out_401[6] is None
    assert out_401[7]["visible"] is True

    def missing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"detail": "Not Found"})

    with _mock_client(missing_handler) as client:
        _, err = dashboard.fetch_latest_metrics(token="tok-adm-999", client=client)
    assert err is not None and "HTTP 404" in err


def test_dashboard_main_enables_settings_footer_link(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    class _FakeDemo:
        def launch(self, **kwargs: Any) -> None:
            captured.update(kwargs)

    monkeypatch.setattr(dashboard, "build_dashboard", lambda: _FakeDemo())
    dashboard.main()
    assert captured["footer_links"] == ["settings"]


def test_custom_css_supports_light_and_dark_mode_contrast() -> None:
    css = dashboard.CUSTOM_CSS
    assert ".dark .agentshield-user-bar" in css
    assert ".dark .agentshield-role-hint" in css
    assert ".dark .agentshield-sbs-col" in css
    assert ".dark .agentshield-quarantine-box" in css
    assert ".agentshield-user-bar b" in css
    assert ".agentshield-role-hint code" in css
    assert "color:#0f172a" in css


def test_dashboard_header_omits_badge_legend() -> None:
    source = Path(dashboard.__file__).read_text(encoding="utf-8")
    start = source.index('<div class="agentshield-header">')
    header_block = source[start:source.index("</div>", start)]
    assert "format_verdict_badge" not in header_block
    assert "format_owasp_chip" not in header_block
    for label in ("ALLOW", "WARN", "BLOCK", "ASI01", "ASI02", "ASI03", "ASI06"):
        assert label not in header_block
