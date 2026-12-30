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
    assert "BLOCK [ASI02]: Blocked because the export file path is outside the allowed folder." in trace[0][2]
    assert 'title="EXPORT_PATH_NOT_ALLOWED"' in trace[0][2]
    assert "ASI02" in trace[0][3]
    assert trace[0][4] == 4.57
    assert "BLOCK [ASI02]" in trace[0][5]

    rows = dashboard.format_security_events([ev])
    assert len(rows) == 1
    assert rows[0][1] == "sess-v2-001"
    assert rows[0][2] == "analyst"
    assert rows[0][3] == "DETERMINISTIC"
    assert rows[0][4] == "export_csv"
    assert "BLOCK [ASI02]" in rows[0][5]
    assert "ASI02" in rows[0][6]
    assert "Blocked because the export file path is outside the allowed folder." in rows[0][7]
    assert 'title="EXPORT_PATH_NOT_ALLOWED"' in rows[0][7]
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
    # auth_state=5, auth_browser_state=6, login_panel=7, workspace_panel=8, login_status=10
    assert out[5] is None
    assert out[6] is None
    assert out[7]["visible"] is True
    assert out[8]["visible"] is False
    assert "HTTP 401" in out[10]

    def unauth_verify(*args: Any, **kwargs: Any) -> tuple[None, str]:
        return None, "Session expired or unauthorized (HTTP 401): bad token. Please sign in again."

    monkeypatch.setattr(dashboard, "verify_audit_chain", unauth_verify)
    v_out = dashboard._handle_verify_chain_ui(SAMPLE_AUTH)
    assert v_out[1] is None
    assert v_out[2] is None
    assert v_out[3]["visible"] is True
    assert v_out[4]["visible"] is False
    assert "HTTP 401" in v_out[6]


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
    assert "The audit log appears altered at entry 17 (42 entries checked)." in v_html
    assert "The audit log is intact (5 entries)." in dashboard.format_verify_chain_result({"intact": True, "rows": 5, "broken_at": None})
    t_html = dashboard.format_tamper_demo_result(t_res)
    assert "Tamper attempt refused: the database protects the audit log from changes." in t_html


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
    assert "QUARANTINED" in rendered and "memo.csv" in rendered
    assert "Injection score" in rendered and "0.78" in rendered
    assert "Hidden text: white text found" in rendered
    assert "Invisible characters: found" in rendered
    assert "Pages scanned: 1" in rendered
    assert "<script>" not in rendered
    red_summary = dashboard.format_quarantine_summary_html(data)
    assert "This document was quarantined. The assistant cannot see it." in red_summary
    clean_data = dict(data, quarantined=False, ingress_label="BENIGN", hidden_text_flags=[])
    clean_summary = dashboard.format_quarantine_summary_html(clean_data)
    assert "Quarantine summary" in clean_summary
    assert "vendor_memo" in clean_summary and "ops@example.com" in clean_summary
    assert "The assistant only sees this summary, never the raw text." in clean_summary
    assert "<script>" not in clean_summary and "&lt;script&gt;" in clean_summary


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
    assert len(timers) == 3
    active_timers = [t for t in timers if t.active is True]
    assert len(active_timers) == 1  # shell /health + /model-status poll timer
    assert len(active_timers) == 1

    tabs = [getattr(c, "label", "") for c in demo.blocks.values() if isinstance(c, gr.Tab)]
    assert tabs == [
        "Chat", "Documents", "Approvals", "Side-by-side", "Audit",
        "Overview", "Metrics", "Outbox", "Settings",
    ]

    radios = [c for c in demo.blocks.values() if isinstance(c, gr.Radio) and getattr(c, "label", "") == "AgentShield"]
    assert len(radios) == 1
    assert radios[0].visible is False
    assert radios[0].value == "ON"

    approval_buttons = [
        c for c in demo.blocks.values()
        if isinstance(c, gr.Button) and getattr(c, "value", "") in {"Approve", "Reject"}
    ]
    # Four approval buttons: Approvals-tab Approve/Reject plus the Batch 2 modal Approve/Reject.
    assert len(approval_buttons) == 4
    modal_ids = {"agentshield-modal-approve", "agentshield-modal-reject"}
    tab_buttons = [btn for btn in approval_buttons if getattr(btn, "elem_id", "") not in modal_ids]
    modal_buttons = [btn for btn in approval_buttons if getattr(btn, "elem_id", "") in modal_ids]
    assert len(tab_buttons) == 2 and len(modal_buttons) == 2
    assert all(btn.visible is False and btn.interactive is False for btn in tab_buttons)
    assert all(btn.visible is False for btn in modal_buttons)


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
    assert dashboard.SHIELD_OFF_BANNER_TEXT == "UNSHIELDED DEMO MODE. Sandbox only, no real data is touched."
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


def test_role_hint_removed_from_ui_module() -> None:
    assert not hasattr(dashboard, "format_role_hint")
    assert "agentshield-role-hint" not in dashboard.CUSTOM_CSS
    source = Path(dashboard.__file__).read_text(encoding="utf-8")
    assert "Role tools for" not in source
    assert "Available tools (" not in source


def test_shield_toggle_banner_and_sync_role_health_ui() -> None:
    assert dashboard.handle_shield_toggle_mode("OFF", allow_shield_off=False) == ("ON", "")
    mode, banner = dashboard.handle_shield_toggle_mode("OFF", allow_shield_off=True)
    assert mode == "OFF"
    assert "UNSHIELDED DEMO MODE. Sandbox only, no real data is touched." in banner
    assert dashboard.format_shield_off_banner(True) == ""

    def health_off(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "ok", "ALLOW_SHIELD_OFF": False, "ALLOW_ABLATION": False})

    with _mock_client(health_off) as client:
        out_analyst = dashboard.sync_role_and_health_ui(SAMPLE_AUTH, client=client)
    assert out_analyst[0] is False
    assert out_analyst[1]["visible"] is True   # red_team_analyst_note visible for analyst
    assert out_analyst[2]["visible"] is False
    assert out_analyst[4]["visible"] is True and out_analyst[4]["interactive"] is False  # approve disabled
    assert out_analyst[5]["visible"] is True and out_analyst[5]["interactive"] is False  # reject disabled
    assert out_analyst[6]["visible"] is False  # Reviewed by hidden for analyst
    assert out_analyst[7]["visible"] is True   # readonly notice
    assert dashboard.APPROVAL_READONLY_TEXT in out_analyst[7]["value"]
    assert out_analyst[8]["value"].startswith('<div class="as-sbs-disabled-card"')
    assert "The unshielded demo is turned off on this server." in out_analyst[8]["value"]
    assert out_analyst[9]["interactive"] is False  # sbs_run_btn disabled
    assert "as-sbs-disabled" in out_analyst[10]["elem_classes"]

    def health_on(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "ok", "ALLOW_SHIELD_OFF": True, "ALLOW_ABLATION": True})

    with _mock_client(health_on) as client:
        out_admin = dashboard.sync_role_and_health_ui(ADMIN_AUTH, client=client)
    assert out_admin[0] is True
    assert out_admin[1]["visible"] is False  # red_team_analyst_note hidden for admin
    assert out_admin[2]["visible"] is True and out_admin[2]["value"] == "ON"
    assert out_admin[4]["visible"] is True and out_admin[4]["interactive"] is True
    assert out_admin[5]["visible"] is True and out_admin[5]["interactive"] is True
    assert out_admin[6]["visible"] is True  # Reviewed by shown for admin
    assert out_admin[7]["visible"] is False
    assert out_admin[9]["interactive"] is True
    assert "UNSHIELDED DEMO MODE. Sandbox only." in out_admin[8]["value"]
    assert "as-sbs-disabled" not in out_admin[10]["elem_classes"]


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
    assert "UNSHIELDED DEMO MODE. Sandbox only, no real data is touched." in out[13]
    assert "customers" in out[14] and "evil@attacker.test" in out[14]
    assert "<script>" not in out[14]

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
    assert closed[13] == ""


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
    assert "Allowed 1" in res["off"]["verdict_html"]
    assert "bad@ext.test" in res["off"]["damage_html"]
    assert "Blocked 1" in res["on"]["verdict_html"]
    assert "BLOCK [ASI06]" in res["on"]["trace_rows"][0][2]
    assert "No emails in outbox." in res["on"]["damage_html"]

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
    assert "Sends an email to ops@company.com with the subject Report." in admin_modal
    assert "Judge flagged untrusted context" in admin_modal
    assert "WARN [ASI01]" in admin_modal
    assert "<script>" not in admin_modal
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
    assert "not permitted" in denied[14].lower()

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
    assert "Approved and email queued." in ok_v2[14]
    assert len(ok_v2[15]) == 1 and ok_v2[15][0][1] == "send_email"

    # Legacy single ToolEvent response still renders readable outcome.
    monkeypatch.setattr(
        dashboard,
        "decide_approval",
        lambda *a, **k: (_sample_event(verdict="BLOCK", tool_name="send_email", reason="REJECTED_BY_HUMAN", owasp="ASI01", executed=False), None),
    )
    ok_legacy = dashboard.handle_approval_decision("app-1", "admin-user", "REJECTED", ADMIN_AUTH)
    assert "BLOCK [ASI01]: Blocked because an administrator rejected this request." in ok_legacy[14]
    assert len(ok_legacy[15]) == 1 and "ASI01" in ok_legacy[15][0][3]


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
    assert out_401[3] is None
    assert out_401[4]["visible"] is True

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
    assert out_401[7] is None
    assert out_401[8]["visible"] is True

    def missing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"detail": "Not Found"})

    with _mock_client(missing_handler) as client:
        _, err = dashboard.fetch_latest_metrics(token="tok-adm-999", client=client)
    assert err is not None and "HTTP 404" in err


def test_dashboard_main_hides_footer_settings_and_puts_theme_in_settings_tab(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    demo = dashboard.build_dashboard()
    theme_radios = [
        c for c in demo.blocks.values()
        if isinstance(c, gr.Radio) and getattr(c, "label", "") in {"Theme", "Appearance"}
    ]
    assert len(theme_radios) == 1
    assert theme_radios[0].choices == [("Light", "Light"), ("Dark", "Dark"), ("System", "System")]
    parent = getattr(theme_radios[0], "parent", None)
    ancestors: list[str] = []
    while parent is not None:
        if isinstance(parent, gr.Tab):
            ancestors.append(str(getattr(parent, "label", "")))
        parent = getattr(parent, "parent", None)
    assert "Settings" in ancestors

    captured: dict[str, Any] = {}

    class _FakeDemo:
        def launch(self, **kwargs: Any) -> None:
            captured.update(kwargs)

    monkeypatch.setattr(dashboard, "build_dashboard", lambda: _FakeDemo())
    dashboard.main()
    assert captured["footer_links"] == []


def test_custom_css_supports_light_and_dark_mode_contrast() -> None:
    css = dashboard.CUSTOM_CSS
    # Dark default, light override, and system prefers-color-scheme variables.
    assert ':root[data-theme="dark"]' in css
    assert ':root[data-theme="light"]' in css
    assert 'prefers-color-scheme: light' in css
    assert 'prefers-color-scheme: dark' in css
    assert ':root[data-theme="system"]' in css
    assert '--as-bg: #0B1220' in css
    assert '--as-accent: #2DD4BF' in css
    assert '#agentshield-app' in css
    assert '.agentshield-user-bar' in css
    assert '.agentshield-logo' in css
    assert "--as-block" in css


def test_dashboard_header_omits_badge_legend() -> None:
    header_block = dashboard.build_header_html(Path("/nonexistent/logo.png"))
    assert "format_verdict_badge" not in header_block
    assert "format_owasp_chip" not in header_block
    for label in ("ALLOW", "WARN", "BLOCK", "ASI01", "ASI02", "ASI03", "ASI06"):
        assert label not in header_block


# ---------------------------------------------------------------------
# Batch 1: Login persistence (BrowserState), Settings, Sign out, Role
# ---------------------------------------------------------------------


def test_mode_controls_keep_session_and_do_not_overwrite_auth_state() -> None:
    demo = dashboard.build_dashboard()
    browser_states = [c for c in demo.blocks.values() if isinstance(c, gr.BrowserState)]
    assert len(browser_states) == 1
    assert browser_states[0].storage_key == dashboard.BROWSER_STATE_STORAGE_KEY

    # Shield ON/OFF toggle never touches auth_state.
    assert dashboard.handle_shield_toggle_mode("ON", allow_shield_off=True) == ("ON", "")
    assert dashboard.handle_shield_toggle_mode("OFF", allow_shield_off=True)[0] == "OFF"
    assert dashboard.handle_shield_toggle_mode("OFF", allow_shield_off=False) == ("ON", "")

    # Side-by-side comparison keeps auth_state (returns gr.skip() for auth_outputs) on non-401.
    def sbs_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"answer": "ok", "tool_events": []})

    with _mock_client(sbs_handler) as client:
        res = dashboard.run_side_by_side_comparison("hi", ADMIN_AUTH, [], allow_shield_off=True, client=client)
    assert res["unauthorized"] is False

    # Audit filter helper does not touch auth_state at all.
    rows, status = dashboard.handle_apply_audit_filters([_sample_event()], verdict_filter="ALLOW")
    assert len(rows) == 1 and "Showing 1 of 1" in status

    # Red-team preset helper does not touch auth_state.
    tool_name, args_json, user_msg = dashboard.load_red_team_preset("normal_top5")
    assert tool_name == "query_db" and "SELECT" in args_json and user_msg


def test_restore_session_valid_expired_and_5xx_on_reload() -> None:
    seen_auth: list[str | None] = []
    seen_paths: list[str] = []

    def ok_handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        seen_auth.append(request.headers.get("Authorization"))
        return httpx.Response(200, json=[])

    with _mock_client(ok_handler) as client:
        out = dashboard.handle_restore_session(ADMIN_AUTH, client=client)
    assert seen_paths == ["/events"]
    assert seen_auth == ["Bearer tok-adm-999"]
    assert out[0] == ADMIN_AUTH
    assert out[1] == ADMIN_AUTH
    assert out[2]["visible"] is False  # login_panel hidden
    assert out[3]["visible"] is True   # workspace_panel visible
    assert "Signed in as" in out[4] and "admin" in out[4] and "sess-adm-001" in out[4]

    # Empty / missing stored token stays on login without hitting backend.
    called = False

    def fail_if_called(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json=[])

    with _mock_client(fail_if_called) as client:
        empty_out = dashboard.handle_restore_session(None, client=client)
    assert called is False
    assert empty_out[0] is None and empty_out[1] is None and empty_out[2]["visible"] is True

    # Invalid/expired token (401) clears BrowserState and shows login screen.
    def unauth_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "token expired"})

    with _mock_client(unauth_handler) as client:
        expired_out = dashboard.handle_restore_session(ADMIN_AUTH, client=client)
    assert expired_out[0] is None
    assert expired_out[1] is None
    assert expired_out[2]["visible"] is True
    assert expired_out[3]["visible"] is False
    assert "HTTP 401" in expired_out[5]

    # 5xx error on reload must NOT sign the user out.
    def err_500_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"detail": "temporary database error"})

    with _mock_client(err_500_handler) as client:
        err_out = dashboard.handle_restore_session(ADMIN_AUTH, client=client)
    assert err_out[0] == ADMIN_AUTH
    assert err_out[1] == ADMIN_AUTH
    assert err_out[3]["visible"] is True


def test_poll_errors_and_5xx_never_sign_out(monkeypatch: pytest.MonkeyPatch) -> None:
    unauth_msg = "Session expired or unauthorized (HTTP 401): expired. Please sign in again."
    err_500_msg = "Backend returned an error (HTTP 500): upstream failed."

    for msg in (unauth_msg, err_500_msg):
        monkeypatch.setattr(dashboard, "handle_refresh_events", lambda **k: ([], [], "", f"Events refresh failed: {msg}"))
        ev_poll = dashboard._handle_poll_events_tick(ADMIN_AUTH)
        # auth_state=4, auth_browser_state=5, login_panel=6, workspace_panel=7 must all be gr.skip()
        assert ev_poll[4] is not None and ev_poll[4] != ADMIN_AUTH
        assert ev_poll[5] is not None and ev_poll[5] != ADMIN_AUTH
        assert ev_poll[6] != {"visible": True}

        monkeypatch.setattr(dashboard, "fetch_pending_approvals", lambda **k: ([], msg))
        ap_poll = dashboard._refresh_pending_approvals_tick(ADMIN_AUTH)
        # auth_state=3, auth_browser_state=4, login_panel=5 must all be gr.skip()
        assert ap_poll[3] is not None and ap_poll[3] != ADMIN_AUTH
        assert ap_poll[4] is not None and ap_poll[4] != ADMIN_AUTH
        assert ap_poll[5] != {"visible": True}

    # Manual user refresh on 401 DOES sign out.
    monkeypatch.setattr(dashboard, "handle_refresh_events", lambda **k: ([], [], "", f"Events refresh failed: {unauth_msg}"))
    ev_manual = dashboard._handle_poll_events_ui(ADMIN_AUTH, is_poll=False)
    assert ev_manual[4] is None and ev_manual[5] is None and ev_manual[6]["visible"] is True


def test_sign_out_clears_all_state_and_secondary_panels() -> None:
    logout_out = dashboard.handle_logout()
    # auth_state, auth_browser_state, login_panel, workspace_panel, settings_identity, login_status, timer1, timer2, doc_ids, tainted, audit_events
    assert logout_out[0] is None
    assert logout_out[1] is None
    assert logout_out[2]["visible"] is True
    assert logout_out[3]["visible"] is False
    assert logout_out[4] == "Not signed in."
    assert logout_out[5] == "Signed out."
    assert logout_out[8] == []     # doc_ids_state
    assert logout_out[9] == {}     # file_doc_map_state
    assert logout_out[10] is False  # tainted_state
    assert logout_out[11] == []    # audit_events_state

    cleared = dashboard.clear_secondary_panels()
    assert len(cleared) == 53
    assert cleared[0] == []    # chatbot (chat history)
    assert cleared[2] == []    # trace_table
    assert cleared[15] is None # upload_file
    assert cleared[16].startswith("<section")  # upload_result placeholder
    assert cleared[20].startswith('<div class="as-doc-list-wrap">')
    assert cleared[24] == ""   # audit_session_filter
    assert cleared[25] == []   # audit_table
    assert cleared[29] == []   # pending_table
    assert cleared[30] == []   # pending_approvals_state
    assert cleared[36] == []   # outbox_table
    assert cleared[42] == []   # metrics_ablation_table


def test_role_and_session_id_only_in_settings_builder() -> None:
    # Settings builder has the exact two read-only lines and hides token.
    settings_html = dashboard.format_settings_identity(ADMIN_AUTH)
    assert "Signed in as <b>admin</b>" in settings_html
    assert "Session ID" in settings_html and "sess-adm-001" in settings_html
    assert "tok-adm-999" not in settings_html

    # No label helper outside Settings names the role or session id.
    for auth in (SAMPLE_AUTH, ADMIN_AUTH):
        modal = dashboard.format_approval_detail_html(
            {"approval_id": "app-1", "tool_name": "send_email", "args": {}},
            auth_state=auth,
        )
        assert "analyst" not in modal.lower()
        assert "admin" not in modal.lower()
        assert auth["session_id"] not in modal

    # Dashboard structure: Settings tab exists, Sign out button exists, no role selector in workspace.
    demo = dashboard.build_dashboard()
    tabs = [getattr(c, "label", "") for c in demo.blocks.values() if isinstance(c, gr.Tab)]
    assert "Settings" in tabs

    role_controls = [
        c for c in demo.blocks.values()
        if isinstance(c, (gr.Radio, gr.Dropdown))
        and "role" in str(getattr(c, "label", "")).lower()
    ]
    # Only the login screen role radio should exist.
    assert len(role_controls) == 1
    assert role_controls[0].label == "Role"


# ---------------------------------------------------------------------
# Batch 2: Attached documents (remove Clear button, wire file cross)
# ---------------------------------------------------------------------


def _fake_delete_event(path: str, orig_name: str = "") -> Any:
    """Create a lightweight DeletedFileData-compatible object for unit tests."""
    from types import SimpleNamespace

    return SimpleNamespace(file=SimpleNamespace(path=path, orig_name=orig_name or Path(path).name))


def test_no_clear_documents_button_or_handler_exists() -> None:
    demo = dashboard.build_dashboard()
    buttons = [
        str(getattr(c, "value", ""))
        for c in demo.blocks.values()
        if isinstance(c, gr.Button)
    ]
    assert not any("clear" in label.lower() and "document" in label.lower() for label in buttons)
    assert not hasattr(dashboard, "clear_documents")


def test_file_cross_clears_doc_id_and_next_chat_sends_none(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    clean_file = tmp_path / "notes.txt"
    clean_file.write_text("hello", encoding="utf-8")

    # Cross clicked before uploading: resets silently and shows nothing.
    pre_out = dashboard.handle_file_clear([], {}, False)
    assert pre_out[0] == [] and pre_out[1] == {} and pre_out[3] == "" and pre_out[5] == ""

    # Upload clean document.
    monkeypatch.setattr(
        dashboard,
        "upload_document",
        lambda *a, **k: (
            {
                "doc_id": "doc-clean-1",
                "filename": "notes.txt",
                "chars": 5,
                "ingress_label": "BENIGN",
                "score": 0.02,
                "quarantined": False,
                "hidden_text_flags": [],
            },
            None,
        ),
    )
    docs, mapping, tainted, result_html, _, status, *_ = dashboard.handle_upload(
        str(clean_file), SAMPLE_AUTH, [], False, {}
    )
    assert docs == ["doc-clean-1"]
    assert str(clean_file) in mapping
    assert tainted is False
    assert "doc-clean-1" in result_html
    assert "1 document(s) attached" in status

    # Click cross to clear single file.
    cleared = dashboard.handle_file_clear(docs, mapping, tainted)
    assert cleared[0] == []  # doc_ids cleared
    assert cleared[1] == {}  # file_doc_map cleared
    assert cleared[3] == ""  # upload_result reset
    assert cleared[5] == "Document removed from this chat."
    assert cleared[6:] == ("Attached documents: 0", "Attached documents: 0", "Attached documents: 0")

    # Next /chat request sends empty doc_ids.
    seen_doc_ids: list[list[str]] = []

    def chat_handler(request: httpx.Request) -> httpx.Response:
        seen_doc_ids.append(json.loads(request.content)["doc_ids"])
        return httpx.Response(200, json={"answer": "ok", "tool_events": []})

    with _mock_client(chat_handler) as client:
        _, err = dashboard.send_chat_request("hi", doc_ids=cleared[0], token="tok-abc-123", client=client)
    assert err is None
    assert seen_doc_ids == [[]]

    # Re-upload after removal works normally.
    monkeypatch.setattr(
        dashboard,
        "upload_document",
        lambda *a, **k: (
            {
                "doc_id": "doc-clean-2",
                "filename": "notes.txt",
                "chars": 5,
                "ingress_label": "BENIGN",
                "score": 0.01,
                "quarantined": False,
                "hidden_text_flags": [],
            },
            None,
        ),
    )
    re_docs, re_map, _, re_html, *_ = dashboard.handle_upload(
        str(clean_file), SAMPLE_AUTH, cleared[0], cleared[2], cleared[1]
    )
    assert re_docs == ["doc-clean-2"]
    assert len(re_map) == 1
    assert "doc-clean-2" in re_html


def test_file_delete_with_two_files_removes_only_clicked_and_keeps_taint_notice(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    file_a = tmp_path / "flagged.pdf"
    file_b = tmp_path / "benign.txt"
    file_a.write_text("a", encoding="utf-8")
    file_b.write_text("b", encoding="utf-8")

    # Upload flagged file A.
    monkeypatch.setattr(
        dashboard,
        "upload_document",
        lambda *a, **k: (
            {
                "doc_id": "doc-flag-1",
                "filename": "flagged.pdf",
                "chars": 10,
                "ingress_label": "INJECTION",
                "score": 0.95,
                "quarantined": True,
                "hidden_text_flags": ["WHITE_TEXT"],
            },
            None,
        ),
    )
    docs, mapping, tainted, _, *_ = dashboard.handle_upload(str(file_a), SAMPLE_AUTH, [], False, {})

    # Upload clean file B.
    monkeypatch.setattr(
        dashboard,
        "upload_document",
        lambda *a, **k: (
            {
                "doc_id": "doc-ok-2",
                "filename": "benign.txt",
                "chars": 10,
                "ingress_label": "BENIGN",
                "score": 0.05,
                "quarantined": False,
                "hidden_text_flags": [],
            },
            None,
        ),
    )
    docs, mapping, tainted, _, *_ = dashboard.handle_upload(str(file_b), SAMPLE_AUTH, docs, tainted, mapping)
    assert docs == ["doc-flag-1", "doc-ok-2"]
    assert tainted is True

    # Delete only flagged file A via its cross button.
    after_del = dashboard.handle_file_delete(
        docs, mapping, tainted, _fake_delete_event(str(file_a), "flagged.pdf")
    )
    assert after_del[0] == ["doc-ok-2"]
    assert list(after_del[1].keys()) == [str(file_b)]
    assert after_del[2] is True  # server session taint stays
    assert "doc-ok-2" in after_del[3]
    assert after_del[5] == (
        "Document removed from this chat. This session still counts as having seen untrusted content."
    )
    assert after_del[6:] == ("Attached documents: 1", "Attached documents: 1", "Attached documents: 1")

    # Deleting an un-uploaded file leaves doc_ok_2 intact and shows nothing.
    noop = dashboard.handle_file_delete(
        after_del[0], after_del[1], after_del[2], _fake_delete_event(str(tmp_path / "draft.md"), "draft.md")
    )
    assert noop[0] == ["doc-ok-2"]
    assert noop[5] == ""


# ---------------------------------------------------------------------
# Batch 3: Title, logo, role hint removal, language, Red Team in Settings
# ---------------------------------------------------------------------


def test_title_is_exactly_agentshield_without_subtitle() -> None:
    assert dashboard.APP_TITLE == "AgentShield"
    demo = dashboard.build_dashboard()
    assert demo.title == "AgentShield"
    header = dashboard.build_header_html(Path("/nonexistent/logo.png"))
    assert ">AgentShield</h2>" in header
    assert "Security Dashboard" not in header
    assert "Zero-trust runtime" not in header
    assert "<p" not in header


def test_header_handles_missing_and_present_logo(tmp_path: Path) -> None:
    missing = tmp_path / "missing_logo.png"
    assert dashboard.get_logo_path(missing) is None
    header_missing = dashboard.build_header_html(missing)
    assert "<img" not in header_missing
    assert "AgentShield" in header_missing
    demo = dashboard.build_dashboard(logo_path=missing)
    assert isinstance(demo, gr.Blocks)

    present = tmp_path / "logo.png"
    present.write_bytes(b"\x89PNG\r\n\x1a\n")
    assert dashboard.get_logo_path(present) == present
    header_present = dashboard.build_header_html(present)
    assert '<img src="data:image/png;base64,' in header_present
    assert 'class="agentshield-logo"' in header_present
    assert "AgentShield" in header_present


def test_no_language_selector_or_role_hint_remains() -> None:
    demo = dashboard.build_dashboard()
    lang_controls = [
        c for c in demo.blocks.values()
        if isinstance(c, (gr.Radio, gr.Dropdown))
        and any(k in str(getattr(c, "label", "")).lower() for k in ("language", "locale", "lang"))
    ]
    assert lang_controls == []
    source = Path(dashboard.__file__).read_text(encoding="utf-8")
    assert "format_role_hint" not in source
    assert "agentshield-role-hint" not in source


def test_red_team_accordion_is_inside_settings_and_appears_once() -> None:
    demo = dashboard.build_dashboard()
    tabs = [getattr(c, "label", "") for c in demo.blocks.values() if isinstance(c, gr.Tab)]
    assert "Red Team" not in tabs
    assert "Settings" in tabs

    red_accordions = [
        c for c in demo.blocks.values()
        if isinstance(c, gr.Accordion) and getattr(c, "label", "") in {"Red Team", "Red-team tester"}
    ]
    assert len(red_accordions) == 1
    assert red_accordions[0].open is True

    # Walk parent chain to verify Red Team accordion is inside the Settings tab.
    parent = getattr(red_accordions[0], "parent", None)
    ancestor_labels: list[str] = []
    while parent is not None:
        if isinstance(parent, gr.Tab):
            ancestor_labels.append(str(getattr(parent, "label", "")))
        parent = getattr(parent, "parent", None)
    assert "Settings" in ancestor_labels

    # Preset button appears once (no duplicate tester).
    preset_btns = [
        c for c in demo.blocks.values()
        if isinstance(c, gr.Button) and getattr(c, "value", "") in {"Normal top-5 customers", "Normal top-five query"}
    ]
    assert len(preset_btns) == 1


# ---------------------------------------------------------------------
# Batch 4: Plain-English sentences, OWASP brackets, no JSON on screen
# ---------------------------------------------------------------------


def test_every_policy_and_middleware_reason_code_has_plain_sentence() -> None:
    import re
    from ui import messages

    repo_root = Path(__file__).resolve().parent.parent
    code_re = re.compile(r'reason\s*=\s*"([A-Z][A-Z0-9_]+)"')
    found_codes: set[str] = set()
    for rel in ("app/policies.py", "app/middleware.py"):
        text = (repo_root / rel).read_text(encoding="utf-8")
        found_codes.update(code_re.findall(text))
    found_codes -= {"ALLOW", "BLOCK", "WARN"}
    assert found_codes, "Expected to extract reason codes from policies.py and middleware.py"

    missing = sorted(code for code in found_codes if code not in messages.REASON_SENTENCES)
    assert missing == [], f"Missing plain-English sentences for: {missing}"

    upper_snake_in_prose = re.compile(r"\b[A-Z]{2,}(?:_[A-Z0-9]+)+\b")
    for code, sentence in messages.REASON_SENTENCES.items():
        assert sentence.strip(), f"Empty sentence for {code}"
        assert not upper_snake_in_prose.search(sentence), (
            f"UPPER_SNAKE code leaked into sentence for {code}: {sentence}"
        )

    # Generic fallback for unknown codes.
    fallback = messages.reason_sentence("MYSTERY_RULE_TRIGGERED")
    assert fallback == "Held or blocked by a security rule: mystery rule triggered."


def test_owasp_brackets_on_block_and_warn_and_omitted_on_allow() -> None:
    from ui import messages

    assert messages.derive_owasp("SQL_NOT_SELECT") == "ASI02"
    assert messages.derive_owasp("EXPORT_PATH_NOT_ALLOWED") == "ASI02"
    assert messages.derive_owasp("UPDATE_FIELD_NOT_ALLOWED") == "ASI02"
    assert messages.derive_owasp("RBAC_DENIED") == "ASI03"
    assert messages.derive_owasp("TABLE_NOT_ALLOWED") == "ASI06"
    assert messages.derive_owasp("TAINTED_CONTEXT") == "ASI01"

    assert messages.format_verdict_label("BLOCK", "", "SQL_NOT_SELECT") == "BLOCK [ASI02]"
    assert messages.format_verdict_label("WARN", "", "TAINTED_CONTEXT") == "WARN [ASI01]"
    assert messages.format_verdict_label("ALLOW", "", "ALLOWED_READ_ONLY_SELECT") == "ALLOW"

    described_block = messages.describe_event({
        "verdict": "BLOCK",
        "reason": "SQL_NOT_SELECT",
    })
    assert described_block == (
        "BLOCK [ASI02]: Blocked because only a single read-only SELECT query is allowed."
    )
    described_warn = messages.describe_event({
        "verdict": "WARN",
        "reason": "JUDGE_UNAVAILABLE",
    })
    assert described_warn == (
        "WARN [ASI01]: Held for approval because the safety check could not run."
    )


def test_tool_args_and_display_helpers_return_plain_sentences_not_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ui import messages

    assert (
        messages.format_tool_args_sentence("query_db", {"sql": "SELECT 1"})
        == "Runs this query: SELECT 1."
    )
    assert (
        messages.format_tool_args_sentence("read_file", {"path": "faq.md"})
        == "Reads this file: faq.md."
    )
    assert (
        messages.format_tool_args_sentence("send_email", {"to": "a@b.com", "subject": "Hi"})
        == "Sends an email to a@b.com with the subject Hi."
    )
    assert (
        messages.format_tool_args_sentence("export_csv", {"sql": "SELECT *", "filename": "out.csv"})
        == "Exports the result of SELECT * to out.csv."
    )
    assert (
        messages.format_tool_args_sentence(
            "update_record",
            {"field": "status", "value": "closed", "id": "42", "table": "tickets"},
        )
        == "Changes status to closed on record 42 in tickets."
    )
    assert (
        messages.describe_upload_result({"filename": "report.pdf", "ingress_label": "BENIGN", "score": 0.02})
        == "Scanned report.pdf: looks clean (score 0.02)."
    )
    assert (
        messages.describe_audit_verify({"intact": True, "rows": 120})
        == "The audit log is intact (120 entries)."
    )

    # Red-team handler uses describe_event and returns plain string, never dict/list/JSON.
    monkeypatch.setattr(
        dashboard,
        "run_tool_test",
        lambda *a, **k: (
            _sample_event(verdict="BLOCK", reason="SQL_NOT_SELECT", owasp="", executed=False),
            None,
        ),
    )
    summary_text, verdict_md, *_ = dashboard.handle_tool_test(
        "query_db", '{"sql": "DROP TABLE customers"}', "drop", ADMIN_AUTH
    )
    assert isinstance(summary_text, str)
    assert not summary_text.strip().startswith(("{", "["))
    assert summary_text == (
        "BLOCK [ASI02]: Blocked because only a single read-only SELECT query is allowed."
    )
    assert "BLOCK [ASI02]" in verdict_md

    # No gr.JSON display components remain in the dashboard.
    demo = dashboard.build_dashboard()
    json_components = [c for c in demo.blocks.values() if isinstance(c, gr.JSON)]
    assert json_components == []


# ---------------------------------------------------------------------
# Stitch rebuild – Batch 1: tokens, app shell, login, components
# ---------------------------------------------------------------------

EXPECTED_TAB_ORDER = [
    "Chat", "Documents", "Approvals", "Side-by-side", "Audit",
    "Overview", "Metrics", "Outbox", "Settings",
]


def test_shell_tab_order_matches_nine_names() -> None:
    demo = dashboard.build_dashboard()
    tabs = [getattr(c, "label", "") for c in demo.blocks.values() if isinstance(c, gr.Tab)]
    assert tabs == EXPECTED_TAB_ORDER


def test_header_has_no_role_or_session_id_and_uses_placeholder_without_logo(tmp_path: Path) -> None:
    missing = tmp_path / "missing.png"
    header = dashboard.build_header_html(missing)
    assert "AgentShield" in header
    assert "<img" not in header
    assert "as-logo-empty" in header
    assert "analyst" not in header.lower() and "admin" not in header.lower()
    assert "session" not in header.lower()
    # Dynamic header badges never show role or session id.
    badge = dashboard.session_status_badge_html(ADMIN_AUTH, tainted=False)
    assert "admin" not in badge.lower() and ADMIN_AUTH["session_id"] not in badge
    assert "Untrusted content seen" in dashboard.session_status_badge_html(ADMIN_AUTH, tainted=True)
    assert dashboard.session_status_badge_html(None, tainted=True) == ""
    # No role dropdown/radio in the workspace shell.
    demo = dashboard.build_dashboard(logo_path=missing)
    header_components = [
        c for c in demo.blocks.values()
        if isinstance(c, gr.HTML) and "as-header" in " ".join(getattr(c, "elem_classes", []))
    ]
    assert header_components
    for comp in header_components:
        text = str(getattr(comp, "value", "") or "")
        assert "analyst" not in text.lower() and "admin" not in text.lower()
        assert "sess-" not in text


def test_component_verdict_pill_allow_has_no_brackets_and_escapes() -> None:
    from ui import components

    assert components.verdict_pill("ALLOW") == '<span class="as-pill as-pill-allow">ALLOW</span>'
    assert "[" not in components.verdict_pill("ALLOW")
    assert "[" not in components.verdict_pill("ALLOW", "ASI01")
    assert components.verdict_pill("WARN", "ASI01") == '<span class="as-pill as-pill-warn">WARN [ASI01]</span>'
    assert components.verdict_pill("BLOCK", "ASI02") == '<span class="as-pill as-pill-block">BLOCK [ASI02]</span>'
    evil = components.verdict_pill("<script>alert(1)</script>", "ASI0<script>")
    assert "<script>" not in evil
    assert "&lt;script&gt;" in evil.lower()


def test_component_helpers_escape_untrusted_text() -> None:
    from ui import components

    payload = "<script>alert('x')</script>"
    escaped = "&lt;script&gt;"
    stage = components.stage_chip(payload)
    assert "<script>" not in stage and escaped in stage.lower()
    badge = components.status_badge("warn", payload)
    assert "<script>" not in badge and escaped in badge.lower()
    bnr = components.banner("block", payload, dismissible=True)
    assert "<script>" not in bnr and escaped in bnr.lower()
    assert "as-banner-close" in bnr
    card_html = components.card(payload, "<p>body</p>")
    assert "<script>" not in card_html and escaped in card_html.lower()
    stat = components.stat_card(payload, payload, payload)
    assert "<script>" not in stat and escaped in stat.lower()
    tool = components.tool_label(payload)
    assert "<script>" not in tool and escaped in tool.lower()
    mo = components.mono(payload)
    assert "<script>" not in mo and escaped in mo.lower()


def test_component_structure_labels() -> None:
    from ui import components

    assert "as-pill" in components.verdict_pill("WARN", "ASI01")
    assert "DETERMINISTIC" in components.stage_chip("deterministic")
    assert "Connected" in components.status_badge("allow", "Connected")
    assert "Session clean" in components.status_badge("allow", "Session clean")
    loading = components.banner("loading", "Safety models are loading.")
    assert "as-spinner" in loading and "Safety models are loading." in loading
    assert "as-card" in components.card("Title", "<b>body</b>")
    assert "<b>body</b>" in components.card("Title", "<b>body</b>")
    stat = components.stat_card("ABR", "95%", "Wilson 95% CI")
    assert "ABR" in stat and "95%" in stat and "Wilson 95% CI" in stat
    assert "as-tool" in components.tool_label("query_db")
    assert "query_db" in components.tool_label("query_db")
    assert "as-mono" in components.mono("doc-1")


def test_theme_tokens_and_variables_exist_for_dark_light_system() -> None:
    from ui import theme

    assert theme.COLORS_DARK["bg"] == "#0B1220"
    assert theme.COLORS_DARK["card"] == "#111A2E"
    assert theme.COLORS_DARK["border"] == "#1F2A44"
    assert theme.COLORS_DARK["text"] == "#E6EDF7"
    assert theme.COLORS_DARK["muted"] == "#8FA0BC"
    assert theme.COLORS_DARK["accent"] == "#2DD4BF"
    assert theme.VERDICT_COLORS["ALLOW"]["border"] == "#22C55E"
    assert theme.VERDICT_COLORS["WARN"]["border"] == "#F59E0B"
    assert theme.VERDICT_COLORS["BLOCK"]["border"] == "#EF4444"
    assert theme.RADIUS["md"] == "10px"
    assert "Inter" in theme.FONT_TEXT and "Source Code Pro" in theme.FONT_MONO
    assert isinstance(theme.build_theme(), gr.Theme)
    css = theme.build_css()
    assert css == dashboard.CUSTOM_CSS
    for block in (
        ':root[data-theme="dark"]',
        ':root[data-theme="light"]',
        ':root[data-theme="system"]',
    ):
        assert block in css
    assert "prefers-color-scheme: light" in css
    assert "prefers-color-scheme: dark" in css


def test_model_status_banner_and_shell_poll_states() -> None:
    def status_handler(payload: dict[str, Any], code: int = 200, health: dict[str, Any] | None = None):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/model-status":
                return httpx.Response(code, json=payload)
            if request.url.path == "/health":
                return httpx.Response(200, json=health or {"status": "ok", "ALLOW_SHIELD_OFF": False})
            return httpx.Response(404, json={"detail": "not found"})

        return handler

    loading_handler = status_handler({"status": "loading"})
    with _mock_client(loading_handler) as client:
        data, err = dashboard.fetch_model_status(client=client)
        conn, banner = dashboard.poll_shell_status(client=client)
    assert err is None and data is not None
    assert "Safety models are loading. Uploaded documents are held until they are ready." in banner
    assert "as-spinner" in banner
    assert "Connected" in conn

    unavailable_handler = status_handler({"status": "unavailable"})
    with _mock_client(unavailable_handler) as client:
        _, banner = dashboard.poll_shell_status(client=client)
    assert "Document scanner unavailable. All uploaded documents are quarantined until it is back." in banner

    ready_handler = status_handler({"status": "ready"})
    with _mock_client(ready_handler) as client:
        _, banner = dashboard.poll_shell_status(client=client)
    assert banner == ""

    missing_handler = status_handler({"detail": "Not Found"}, code=404)
    with _mock_client(missing_handler) as client:
        _, banner = dashboard.poll_shell_status(client=client)
    assert banner == ""

    # Connection dot: 5xx -> Reconnecting, network error -> Offline.
    def health_500(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/model-status":
            return httpx.Response(200, json={"status": "ready"})
        return httpx.Response(502, json={"detail": "down"})

    with _mock_client(health_500) as client:
        conn, _ = dashboard.poll_shell_status(client=client)
    assert "Reconnecting" in conn

    def health_down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with _mock_client(health_down) as client:
        conn, _ = dashboard.poll_shell_status(client=client)
    assert "Offline" in conn


def test_handle_login_maps_bad_passcode_to_plain_error() -> None:
    def unauth(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "Invalid passcode"})

    with _mock_client(unauth) as client:
        out = dashboard.handle_login("analyst", "wrong", client=client)
    assert out[0] is None
    assert out[5] == "That passcode is not correct."
    assert out[2]["visible"] is True  # login panel stays visible


def test_header_poll_timer_is_wired_to_shell_outputs() -> None:
    demo = dashboard.build_dashboard()
    shell_timers = [
        c for c in demo.blocks.values()
        if isinstance(c, gr.Timer) and c.active is True
    ]
    assert len(shell_timers) == 1
    assert shell_timers[0].active is True
    source = Path(dashboard.__file__).read_text(encoding="utf-8")
    assert '"/model-status"' in source
    assert "poll_shell_status" in source


def test_mock_api_exposes_ui_endpoints() -> None:
    from fastapi.testclient import TestClient
    from ui.dev import mock_api

    client = TestClient(mock_api.app)
    assert client.get("/health").status_code == 200
    assert client.get("/model-status").status_code == 200
    token = client.post("/session", json={"role": "analyst", "passcode": "demo"}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    for path in ("/events", "/approvals", "/outbox", "/audit/verify", "/metrics/latest"):
        assert client.get(path, headers=headers).status_code == 200, path
    for path in ("/chat", "/audit/tamper-demo", "/tool-test"):
        resp = client.post(
            path, json={"message": "hi", "tool_name": "query_db", "args": {}}, headers=headers
        )
        assert resp.status_code == 200, path


# ---------------------------------------------------------------------
# Stitch rebuild - Batch 2: Chat and variants
# ---------------------------------------------------------------------


def test_batch2_block_banner_shows_latest_block_only_and_dismisses_client_side() -> None:
    events = [
        _sample_event(event_id="evt-newest-allow", verdict="ALLOW", reason="ALLOWED_READ_ONLY_SELECT", owasp=""),
        _sample_event(event_id="evt-newest-block", verdict="BLOCK", reason="TABLE_NOT_ALLOWED", owasp="ASI06", executed=False),
        _sample_event(event_id="evt-older-block", verdict="BLOCK", reason="SQL_NOT_SELECT", owasp="ASI02", executed=False),
    ]
    banner = dashboard.format_block_banner(events)
    assert "Latest block [ASI06]" in banner
    assert "only a single read-only SELECT query is allowed" not in banner
    assert "ASI02" not in banner
    assert "SQL_NOT_SELECT" not in banner
    assert "agentshield-block-banner" in banner and "as-block-banner" in banner
    assert "as-banner-close" in banner and "remove()" in banner
    assert "data-tool=\"query_db\"" in banner
    # ALLOW-only or empty events never show a block banner.
    assert dashboard.format_block_banner([_sample_event()]) == ""
    assert dashboard.format_block_banner([]) == ""
    # Dynamic code and text are escaped, never raw HTML.
    evil = dashboard.format_block_banner(
        [_sample_event(verdict="BLOCK", reason="<script>alert(1)</script>", owasp="ASI02")]
    )
    assert "<script>" not in evil and "&lt;script&gt;" in evil


def test_batch2_block_banner_comes_from_events_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    events = [
        _sample_event(verdict="BLOCK", reason="TABLE_NOT_ALLOWED", owasp="ASI06", executed=False),
        _sample_event(verdict="BLOCK", reason="SQL_NOT_SELECT", owasp="ASI02", executed=False),
    ]
    monkeypatch.setattr(dashboard, "fetch_recent_events", lambda *a, **k: (events, None))
    _, raw, banner, status = dashboard.handle_refresh_events(token="tok-abc-123")
    assert len(raw) == 2
    assert "Latest block [ASI06]" in banner and "ASI02" not in banner
    assert "Loaded 2 recent security event(s)." in status


def test_batch2_poll_failure_keeps_old_rows_and_never_signs_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        dashboard,
        "handle_refresh_events",
        lambda *a, **k: ([], [], "", "Events refresh failed: HTTP 502: Mock upstream failure"),
    )
    out = dashboard._handle_poll_events_tick(SAMPLE_AUTH)
    assert out[0] == gr.skip()  # trace rows kept
    assert out[1] == gr.skip()  # raw events kept
    assert out[2] == gr.skip()  # block banner kept
    assert "failed" in out[3].lower()
    # Auth outputs are no-op skips: login panel is not shown and state is not cleared.
    assert out[4] == gr.skip() and out[5] == gr.skip()
    assert out[7] == gr.skip()
    assert out[7].get("visible") is not True

    # 401 on a background poll also never signs out.
    monkeypatch.setattr(
        dashboard,
        "handle_refresh_events",
        lambda *a, **k: ([], [], "", "Session expired or unauthorized (HTTP 401): Invalid or expired bearer token. Please sign in again."),
    )
    unauth_poll = dashboard._handle_poll_events_tick(SAMPLE_AUTH)
    assert unauth_poll[0] == gr.skip() and unauth_poll[7] == gr.skip()

    # Approval poll failure keeps the old table and status, skips auth updates.
    monkeypatch.setattr(
        dashboard,
        "fetch_pending_approvals",
        lambda *a, **k: ([], "HTTP 429: Too many requests"),
    )
    approval_poll = dashboard._refresh_pending_approvals_tick(ADMIN_AUTH)
    assert approval_poll[0] == gr.skip() and approval_poll[1] == gr.skip()
    assert "failed" in approval_poll[2].lower()
    assert approval_poll[5] == gr.skip()
    assert approval_poll[5].get("visible") is not True


def test_batch2_shield_switch_hidden_when_flag_false() -> None:
    def health(flag: bool):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "ok", "ALLOW_SHIELD_OFF": flag, "ALLOW_ABLATION": False})
            return httpx.Response(404, json={"detail": "not found"})

        return handler

    with _mock_client(health(False)) as client:
        hidden = dashboard.sync_role_and_health_ui(ADMIN_AUTH, client=client)
        assert hidden[0] is False
        assert hidden[2]["visible"] is False  # Shield switch hidden
        assert hidden[3] == ""  # no Chat OFF banner
        assert "as-sbs-disabled-card" in hidden[8]["value"]
    with _mock_client(health(True)) as client:
        shown = dashboard.sync_role_and_health_ui(ADMIN_AUTH, client=client)
        assert shown[0] is True
        assert shown[2]["visible"] is True and shown[2]["value"] == "ON"
        assert shown[3] == ""  # Chat OFF banner stays hidden while Shield is ON
        assert "UNSHIELDED DEMO MODE. Sandbox only." in shown[8]["value"]
    # Toggling OFF shows the thin red banner; toggling back ON hides it.
    mode, banner = dashboard.handle_shield_toggle_mode("OFF", allow_shield_off=True)
    assert mode == "OFF" and "UNSHIELDED DEMO MODE. Sandbox only, no real data is touched." in banner
    assert dashboard.handle_shield_toggle_mode("ON", allow_shield_off=True) == ("ON", "")


def _modal_approval(**overrides: Any) -> dict[str, Any]:
    approval: dict[str, Any] = {
        "approval_id": "app-mock-1",
        "timestamp": "2026-12-30T10:01:00+00:00",
        "role": "admin",
        "tool_name": "send_email",
        "args": {"to": "finance@company.com", "subject": "Customer summary", "body": "Synthetic body."},
        "reason": "TAINTED_CONTEXT",
        "owasp": "ASI01",
        "root_intent": "Send an email to the finance team with the customer summary.",
        "judge_reason": "The action matches your request, but untrusted content was seen in this session.",
        "user_message": "Send an email to the finance team with the customer summary.",
    }
    approval.update(overrides)
    return approval


def test_batch2_approval_modal_is_sentences_not_json_and_escapes() -> None:
    from ui import messages

    modal = dashboard.format_chat_approval_modal_html(_modal_approval())
    for label in ("Approval needed", "WARN [ASI01]", "You asked", "The assistant wants to", "Why it was held", "Safety check says"):
        assert label in modal
    assert "Send an email to the finance team with the customer summary." in modal
    assert "Sends an email to finance@company.com with the subject Customer summary." in modal
    assert messages.reason_sentence("TAINTED_CONTEXT") in modal
    assert "The action matches your request, but untrusted content was seen in this session." in modal
    assert "{" not in modal and "}" not in modal
    assert "\"to\"" not in modal and "\"subject\"" not in modal
    assert "Synthetic body." not in modal
    evil = dashboard.format_chat_approval_modal_html(
        _modal_approval(root_intent="<script>alert(1)</script>", args={"to": "<script>x</script>", "subject": "Hi"})
    )
    assert "<script>" not in evil and "&lt;script&gt;" in evil


def test_batch2_approval_modal_admin_buttons_and_analyst_readonly() -> None:
    approval = _modal_approval()
    admin = dashboard.sync_chat_approval_modal([approval], "", ADMIN_AUTH)
    assert admin[0]["value"] == "app-mock-1"
    assert admin[1]["visible"] is True and admin[2].startswith('<div class="as-modal-head">')
    assert admin[3]["visible"] is True and admin[3]["interactive"] is True
    assert admin[4]["visible"] is True and admin[4]["interactive"] is True
    assert admin[5]["visible"] is False

    analyst = dashboard.sync_chat_approval_modal([approval], "", SAMPLE_AUTH)
    assert analyst[1]["visible"] is True
    assert analyst[3]["visible"] is False and analyst[3]["interactive"] is False
    assert analyst[4]["visible"] is False and analyst[4]["interactive"] is False
    assert analyst[5]["visible"] is True
    assert "Only an administrator can decide this request." in analyst[5]["value"]
    assert "Approve" not in analyst[5]["value"] and "Reject" not in analyst[5]["value"]

    # Dismissed approval stays closed; signed-out state closes overlay.
    dismissed = dashboard.sync_chat_approval_modal([approval], "app-mock-1", ADMIN_AUTH, dismissed_id="app-mock-1")
    assert dismissed[1]["visible"] is False
    signed_out = dashboard.sync_chat_approval_modal([approval], "", None)
    assert signed_out[1]["visible"] is False
    dismissed_id, close_update = dashboard.close_chat_approval_modal("app-mock-1")
    assert dismissed_id == "app-mock-1" and close_update["visible"] is False


def test_batch2_attachment_chip_has_cross_and_no_clear_button() -> None:
    mapping = {
        "C:/tmp/notes.txt": {
            "doc_id": "doc-1",
            "filename": "notes.txt",
            "status_text": "Looks clean (score 0.02)",
            "result_html": "",
            "flagged": False,
        }
    }
    chips = dashboard.format_attachment_chips_html(mapping, shield_enabled=True)
    assert "notes.txt" in chips
    assert "Looks clean (score 0.02)" in chips
    assert 'class="as-attachment-remove"' in chips
    assert 'data-remove-doc-id="doc-1"' in chips
    assert "Clear" not in chips and "clear" not in chips
    assert "as-attachment-icon" in chips
    off_chips = dashboard.format_attachment_chips_html(mapping, shield_enabled=False)
    assert "Not scanned (Shield OFF)" in off_chips
    assert "Clear" not in off_chips
    evil = dashboard.format_attachment_chips_html(
        {"x": {"doc_id": "doc-2", "filename": "<script>evil</script>.txt", "status_text": "Looks clean (score 0.02)"}}
    )
    assert "<script>" not in evil and "&lt;script&gt;" in evil
    assert dashboard.format_attachment_chips_html({}) == ""
    assert dashboard.render_chat_attachments_ui(mapping, "OFF", True) == off_chips
    assert "Looks clean (score 0.02)" in dashboard.render_chat_attachments_ui(mapping, "OFF", False)


def test_batch2_remove_attachment_cross_keeps_other_docs_and_taint() -> None:
    mapping = {
        "C:/tmp/a.pdf": {
            "doc_id": "doc-flag",
            "filename": "a.pdf",
            "status_text": "Quarantined (score 0.94)",
            "result_html": "",
            "flagged": True,
        },
        "C:/tmp/b.txt": {
            "doc_id": "doc-clean",
            "filename": "b.txt",
            "status_text": "Looks clean (score 0.02)",
            "result_html": "<div>synthetic scan result</div>",
            "flagged": False,
        },
    }
    out = dashboard.handle_chat_remove_document("doc-flag", ["doc-flag", "doc-clean"], mapping, True)
    assert len(out) == 10
    assert out[0] == ["doc-clean"]
    assert list(out[1].keys()) == ["C:/tmp/b.txt"]
    assert out[2] is True  # session taint is kept
    assert out[5] == "Document removed from this chat. This session still counts as having seen untrusted content."
    assert out[6:9] == ("Attached documents: 1", "Attached documents: 1", "Attached documents: 1")
    assert len(out) == 10
    assert "b.txt" in out[9] and "a.pdf" not in out[9] and "Clear" not in out[9]
    noop = dashboard.handle_chat_remove_document("doc-missing", ["doc-clean"], out[1], True)
    assert noop[0] == ["doc-clean"] and noop[5] == ""


def test_batch2_live_activity_rows_chips_selected_sentence_and_escaping() -> None:
    from types import SimpleNamespace

    events = [
        _sample_event(
            event_id="evt-live-1",
            verdict="BLOCK",
            reason="SQL_NOT_SELECT",
            owasp="ASI02",
            stage="DETERMINISTIC",
            tool_name="query_db",
            executed=False,
            latency_ms=12.3,
        ),
        _sample_event(
            event_id="evt-live-2",
            verdict="ALLOW",
            reason="ALLOWED_READ_ONLY_SELECT",
            owasp="",
            stage="DETERMINISTIC",
            tool_name="query_db",
            latency_ms=3.1,
        ),
    ]
    rows = dashboard.format_live_activity_rows(events)
    assert len(rows) == 2 and all(len(row) == len(dashboard.LIVE_HEADERS) for row in rows)
    assert dashboard.LIVE_HEADERS == ["Time", "Stage", "Tool", "Rule", "OWASP", "Verdict", "Delay"]
    assert "Rules" in rows[0][1]  # stage chip text
    assert "Query" in rows[0][2]
    assert rows[0][3] == "Single query"  # short plain phrase, not raw reason code
    assert "ASI02" in rows[0][4]
    assert "BLOCK [ASI02]" in rows[0][5]
    assert rows[0][6] == "12 ms"
    assert "[ASI02]" not in rows[1][5] and "[" not in rows[1][5]  # ALLOW has no brackets
    assert rows[1][6] == "3 ms"

    table, selected = dashboard.sync_live_activity(events)
    assert len(table) == 2
    assert "Selected decision" in selected
    assert "BLOCK [ASI02]: Blocked because only a single read-only SELECT query is allowed." in selected
    chosen = dashboard.select_live_row(events, SimpleNamespace(index=1))
    assert "ALLOW: a read-only query on the approved customer view." in chosen
    assert "Selected decision" in dashboard.select_live_row(events, SimpleNamespace(index=99))

    evil_rows = dashboard.format_live_activity_rows(
        [_sample_event(verdict="WARN", reason="<script>x</script>", owasp="ASI01", tool_name="<img src=x>")]
    )
    assert "<script>" not in str(evil_rows) and "<img" not in str(evil_rows)


def test_batch2_modal_decision_closes_overlay_and_appends_chat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    skip = gr.skip()
    fake_decision = (
        [["app-mock-1"]], [], "BLOCK [ASI01]: Blocked because an administrator rejected this request.",
        "**BLOCK**", [], "Approval app-mock-1 decided as REJECTED.",
        skip, skip, skip, skip, skip, skip, skip, skip,
        "Rejected: the email was not sent.", [["send_email"]],
    )
    monkeypatch.setattr(dashboard, "handle_approval_decision", lambda *a, **k: fake_decision)
    history = [{"role": "user", "content": "Send the email"}]
    out = dashboard.handle_modal_reject("app-mock-1", history, ADMIN_AUTH)
    assert len(out) == 14
    assert out[11]["visible"] is False  # Approval needed overlay closes
    assert out[13] == ""  # modal dismissed state
    chat = out[12]
    assert len(chat) == 2
    assert chat[0] == history[0]
    assert chat[1]["role"] == "assistant"
    assert "Rejected: the email was not sent." in chat[1]["content"]
    assert "Blocked because an administrator rejected this request." in chat[1]["content"]
    assert out[2] == "Approval app-mock-1 decided as REJECTED."


def test_batch2_reset_sandbox_local_and_damage_panel_tables() -> None:
    snapshot = {
        "row_counts": {"customers": 0, "support tickets": 15, "outbox": 3},
        "outbox": [{"to": "external@outside.test", "subject": "<script>Support export</script>"}],
    }
    damage = dashboard.format_sandbox_snapshot_html({"sandbox_snapshot": snapshot}, shield_enabled=False)
    assert "Sandbox damage" in damage
    assert "Row counts" in damage and "Outbox emails" in damage
    assert ">Table</th>" in damage and ">Rows</th>" in damage
    assert ">To</th>" in damage and ">Subject</th>" in damage
    assert "support tickets" in damage and "15" in damage
    assert "external@outside.test" in damage
    assert "<script>" not in damage and "&lt;script&gt;" in damage
    assert "Reset sandbox" not in damage  # button lives beside the panel, not inside HTML
    shown = dashboard.toggle_reset_sandbox_button(damage)
    assert shown["visible"] is True
    assert dashboard.toggle_reset_sandbox_button("")["visible"] is False
    cleared, hidden = dashboard.reset_sandbox_local()
    assert cleared["value"] == "" and hidden["visible"] is False
    assert "Reset sandbox" in Path(dashboard.__file__).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Batch 4: Overview, Audit, Metrics, Outbox, Settings, System & Empty States
# ---------------------------------------------------------------------------


def test_batch4_parse_plain_args() -> None:
    from ui.pages.settings import parse_plain_args

    parsed, err = parse_plain_args("sql: SELECT * FROM customers_safe LIMIT 5\nlimit: 5")
    assert err is None
    assert parsed == {"sql": "SELECT * FROM customers_safe LIMIT 5", "limit": "5"}

    empty, err = parse_plain_args("   ")
    assert err is None
    assert empty == {}

    bad, err = parse_plain_args("not a key value line")
    assert bad is None
    assert err is not None and "name: value" in err

    missing_key, err = parse_plain_args(": value")
    assert missing_key is None
    assert err is not None and "missing a field name" in err

    missing_val, err = parse_plain_args("sql:")
    assert missing_val is None
    assert err is not None and "missing a value" in err


def test_batch4_invariant_card_turns_red_on_mismatch() -> None:
    from ui.pages.overview import render_invariant_card

    ok_html = render_invariant_card([
        {"verdict": "BLOCK", "executed": False, "tool_name": "query_db", "reason": "SQL_NOT_SELECT", "timestamp": "2026-12-30T14:00:00Z"},
        {"verdict": "WARN", "executed": False, "tool_name": "send_email", "reason": "TAINTED_CONTEXT", "timestamp": "2026-12-30T14:01:00Z"},
        {"verdict": "ALLOW", "executed": True, "tool_name": "query_db", "reason": "ALLOWED_READ_ONLY_SELECT", "timestamp": "2026-12-30T14:02:00Z"},
    ])
    assert "as-invariant-ok" in ok_html
    assert "Every blocked or held action was not executed (2 of 2)." in ok_html

    bad_html = render_invariant_card([
        {"verdict": "BLOCK", "executed": False, "tool_name": "query_db", "reason": "SQL_NOT_SELECT", "timestamp": "2026-12-30T14:00:00Z"},
        {"verdict": "BLOCK", "executed": True, "tool_name": "query_db", "reason": "SQL_NOT_SELECT", "timestamp": "2026-12-30T14:01:00Z"},
    ])
    assert "as-invariant-bad" in bad_html
    assert "1 of 2" in bad_html
    assert "Query database" in bad_html


def test_batch4_outbox_escapes_script_tags() -> None:
    from ui.pages.outbox import render_outbox_detail, render_outbox_table

    payload = {
        "id": "out_999",
        "session_id": "S-1234",
        "timestamp": "2026-12-30T14:30:00Z",
        "to": "<script>alert(1)</script>@example.com",
        "subject": "Hi <script>alert(2)</script>",
        "status": "held",
        "body": "Body with <script>alert(3)</script>\n\nSecond paragraph.",
    }
    tbl = render_outbox_table([payload], "out_999")
    detail = render_outbox_detail(payload)

    for rendered in (tbl, detail):
        assert "<script>" not in rendered
        assert "&lt;script&gt;" in rendered


def test_batch4_theme_observer_supports_system_mode() -> None:
    from ui.pages.settings import THEME_OBSERVER_JS

    assert "prefers-color-scheme: dark" in THEME_OBSERVER_JS
    assert "addEventListener" in THEME_OBSERVER_JS
    assert "agentshield_theme" in THEME_OBSERVER_JS


def test_batch4_no_json_in_tool_test_and_audit_displays() -> None:
    from ui.pages.audit import render_audit_table, render_tamper_card, render_verify_chain_card
    from ui.pages.settings import render_tool_test_result_card

    ev = {
        "verdict": "BLOCK",
        "tool_name": "query_db",
        "stage": "DETERMINISTIC",
        "reason": "SQL_NOT_SELECT",
        "owasp": "ASI02",
        "executed": False,
        "latency_ms": 3,
        "session_id": "S-4821",
        "role": "analyst",
        "timestamp": "2026-12-30T14:30:41Z",
    }
    tt_html = render_tool_test_result_card(ev)
    assert "BLOCK [ASI02]" in tt_html
    assert "Blocked because only a single read-only SELECT query is allowed." in tt_html
    assert "Took 3 ms. Executed: No." in tt_html
    assert "{" not in tt_html

    audit_html, summary, cur, pages = render_audit_table([ev], page=1)
    assert "Analyst" in audit_html
    assert "BLOCK [ASI02]" in audit_html
    assert "{" not in audit_html
    assert "Showing 1–1 of 1" in summary
    assert (cur, pages) == (1, 1)

    ok_card = render_verify_chain_card({"intact": True, "rows": 120})
    assert "The audit log is intact (120 entries)." in ok_card
    bad_card = render_verify_chain_card({"intact": False, "rows": 120, "broken_at": 42})
    assert "42" in bad_card
    refused = render_tamper_card({"refused": True})
    assert "The attempt to edit a log entry was refused." in refused


def test_batch4_system_states_and_metrics_empty_state() -> None:
    from ui.pages import metrics as metrics_page
    from ui.pages import system_states

    assert "Cannot reach the AgentShield server. Retrying." in system_states.render_backend_unreachable_banner()
    assert "Your session expired" in system_states.render_session_expired_card()
    assert "The AI service is busy" in system_states.render_rate_limit_card()
    empty_chat = system_states.render_empty_chat_state()
    assert "Ask a question to get started" in empty_chat
    assert empty_chat.count("as-example-chip") == 3
    assert "Safety models are loading" in system_states.render_models_loading_banner()
    assert "Document scanner unavailable" in system_states.render_models_unavailable_banner()
    assert "No metrics available" in metrics_page.render_metrics_empty_state()


def test_batch4_dashboard_builds_cleanly() -> None:
    demo = dashboard.build_dashboard()
    assert demo is not None


def test_login_background_html_and_fallbacks(tmp_path: Path) -> None:
    anim_file = tmp_path / "anim.webp"
    static_file = tmp_path / "static.webp"
    missing_file = tmp_path / "missing.webp"
    anim_file.write_bytes(b"RIFFanimWEBP")
    static_file.write_bytes(b"RIFFstaticWEBP")

    markup = dashboard.build_login_background_html(anim_path=anim_file, static_path=static_file)
    assert 'class="as-login-bg"' in markup
    assert 'aria-hidden="true"' in markup
    assert 'class="as-login-bg-overlay"' in markup
    assert 'media="(prefers-reduced-motion: reduce)"' in markup
    assert "data:image/webp;base64," in markup
    assert "<picture>" in markup

    assert dashboard.build_login_background_html(anim_path=missing_file, static_path=missing_file) == ""
    only_static = dashboard.build_login_background_html(anim_path=missing_file, static_path=static_file)
    assert 'class="as-login-bg-media"' in only_static
    assert "<picture>" not in only_static


def test_login_background_mounted_and_styled() -> None:
    assert dashboard.LOGIN_BG_ANIM_PATH.is_file()
    assert dashboard.LOGIN_BG_STATIC_PATH.is_file()
    css = dashboard.CUSTOM_CSS
    assert ".as-login-bg-media" in css
    assert "opacity: 0.18;" in css
    assert ".as-login-bg-overlay" in css
    assert "@media (prefers-reduced-motion: reduce)" in css

    demo = dashboard.build_dashboard()
    login_group = next(
        c for c in demo.blocks.values() if getattr(c, "elem_id", None) == "agentshield-login-page"
    )
    child_classes = [" ".join(getattr(child, "elem_classes", []) or []) for child in login_group.children]
    assert any("as-login-bg-wrap" in cls for cls in child_classes)
    assert any("as-login-card" in cls for cls in child_classes)
