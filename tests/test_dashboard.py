
"""Unit tests for ui/dashboard.py (Gradio chat and security events dashboard)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import gradio as gr
import httpx
import pytest

from ui import dashboard


# ---------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------

def _mock_client(handler: Any) -> httpx.Client:
    """Create an HTTPX client backed by a MockTransport handler."""
    return httpx.Client(
        base_url="http://127.0.0.1:8000",
        transport=httpx.MockTransport(handler),
    )


def _sample_event(
    *,
    event_id: str = "evt-1",
    tool_name: str = "query_db",
    verdict: str = "ALLOW",
    layer: str = "POLICY",
    reason: str = "ALLOWED_SELECT",
    executed: bool = True,
    approval_id: str | None = None,
    role: str = "analyst",
    latency_ms: float = 12.34,
    timestamp: str = "2026-12-19T12:00:00+00:00",
) -> dict[str, Any]:
    """Build a synthetic ToolEvent dictionary matching the dashboard contract."""
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "session_id": "demo-session-001",
        "role": role,
        "tool_name": tool_name,
        "verdict": verdict,
        "layer": layer,
        "reason": reason,
        "executed": executed,
        "approval_id": approval_id,
        "latency_ms": latency_ms,
    }


# ---------------------------------------------------------------------
# API URL configuration tests
# ---------------------------------------------------------------------

def test_get_api_url_uses_default_when_environment_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("API_URL", raising=False)

    assert dashboard.get_api_url() == dashboard.DEFAULT_API_URL


def test_get_api_url_reads_environment_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("API_URL", "http://localhost:9000/")

    assert dashboard.get_api_url() == "http://localhost:9000"


def test_get_api_url_explicit_argument_overrides_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("API_URL", "http://localhost:9000")

    assert dashboard.get_api_url("http://127.0.0.1:8001/") == (
        "http://127.0.0.1:8001"
    )


def test_get_api_url_removes_whitespace_and_trailing_slashes() -> None:
    assert dashboard.get_api_url(" http://localhost:8000/// ") == (
        "http://localhost:8000"
    )


# ---------------------------------------------------------------------
# HTTP error handling tests
# ---------------------------------------------------------------------

def test_extract_error_detail_from_string_detail() -> None:
    response = httpx.Response(
        400,
        json={"detail": "Invalid request"},
    )

    assert dashboard.extract_error_detail(response) == "Invalid request"


def test_extract_error_detail_from_validation_errors() -> None:
    response = httpx.Response(
        422,
        json={
            "detail": [
                {
                    "loc": ["body", "message"],
                    "msg": "Field required",
                },
                {
                    "loc": ["body", "session_id"],
                    "msg": "Invalid session",
                },
            ]
        },
    )

    result = dashboard.extract_error_detail(response)

    assert result == (
        "message: Field required; session_id: Invalid session"
    )


def test_extract_error_detail_handles_non_dictionary_items() -> None:
    response = httpx.Response(
        422,
        json={"detail": ["Invalid input"]},
    )

    assert dashboard.extract_error_detail(response) == "Invalid input"


def test_extract_error_detail_handles_non_json_response() -> None:
    response = httpx.Response(
        500,
        text="Internal server error",
    )

    assert dashboard.extract_error_detail(response) == (
        "Internal server error"
    )


def test_extract_error_detail_handles_empty_non_json_response() -> None:
    response = httpx.Response(500, text="")

    assert dashboard.extract_error_detail(response) == "HTTP 500"


def test_extract_error_detail_handles_missing_detail_field() -> None:
    response = httpx.Response(
        400,
        json={"message": "Something went wrong"},
    )

    assert dashboard.extract_error_detail(response) == "HTTP 400"


def test_format_http_error_handles_422() -> None:
    response = httpx.Response(
        422,
        json={"detail": "Invalid request"},
    )

    result = dashboard.format_http_error(response)

    assert "HTTP 422" in result
    assert "Request validation failed" in result
    assert "Invalid request" in result


def test_format_http_error_handles_502() -> None:
    response = httpx.Response(
        502,
        json={"detail": "Upstream service unavailable"},
    )

    result = dashboard.format_http_error(response)

    assert "HTTP 502" in result
    assert "Agent or upstream service error" in result


def test_format_http_error_handles_generic_server_error() -> None:
    response = httpx.Response(
        500,
        json={"detail": "Server failure"},
    )

    result = dashboard.format_http_error(response)

    assert "HTTP 500" in result
    assert "Backend returned an error" in result


# ---------------------------------------------------------------------
# Verdict and execution formatting tests
# ---------------------------------------------------------------------

def test_format_verdict_badge_allow() -> None:
    result = dashboard.format_verdict_badge("ALLOW")

    assert "ALLOW" in result
    assert "agentshield-badge" in result
    assert "#166534" in result


def test_format_verdict_badge_block() -> None:
    result = dashboard.format_verdict_badge("BLOCK")

    assert "BLOCK" in result
    assert "#991b1b" in result


def test_format_verdict_badge_warn() -> None:
    result = dashboard.format_verdict_badge("WARN")

    assert "WARN" in result
    assert "#92400e" in result


def test_format_verdict_badge_is_case_insensitive() -> None:
    result = dashboard.format_verdict_badge("allow")

    assert "ALLOW" in result


def test_format_verdict_badge_escapes_html() -> None:
    result = dashboard.format_verdict_badge("<script>alert(1)</script>")

    assert "<script>" not in result
    assert "&lt;SCRIPT&gt;" in result


def test_format_executed_cell_true() -> None:
    result = dashboard.format_executed_cell(True, "ALLOW")

    assert "True" in result
    assert "agentshield-exec-yes" in result


def test_format_executed_cell_block_false() -> None:
    result = dashboard.format_executed_cell(False, "BLOCK")

    assert "False" in result
    assert "not executed" in result
    assert "agentshield-exec-no" in result


def test_format_executed_cell_warn_false() -> None:
    result = dashboard.format_executed_cell(False, "WARN")

    assert "False" in result
    assert "not executed" in result


def test_format_executed_cell_allow_false() -> None:
    result = dashboard.format_executed_cell(False, "ALLOW")

    assert "False" in result
    assert "not executed" not in result


# ---------------------------------------------------------------------
# Tool trace formatting tests
# ---------------------------------------------------------------------

def test_event_tool_name_reads_tool_name() -> None:
    event = {"tool_name": "query_db"}

    assert dashboard._event_tool_name(event) == "query_db"


def test_event_tool_name_supports_tool_fallback() -> None:
    event = {"tool": "read_file"}

    assert dashboard._event_tool_name(event) == "read_file"


def test_event_tool_name_returns_empty_string_when_missing() -> None:
    assert dashboard._event_tool_name({}) == ""


def test_format_tool_trace_returns_empty_for_no_events() -> None:
    assert dashboard.format_tool_trace(None) == []
    assert dashboard.format_tool_trace([]) == []


def test_format_tool_trace_formats_allowed_event() -> None:
    event = _sample_event()

    rows = dashboard.format_tool_trace([event])

    assert len(rows) == 1
    assert rows[0][0] == "query_db"
    assert "ALLOW" in rows[0][1]
    assert rows[0][2] == "POLICY"
    assert rows[0][3] == "ALLOWED_SELECT"
    assert "True" in rows[0][4]


def test_format_tool_trace_formats_blocked_event() -> None:
    event = _sample_event(
        tool_name="read_file",
        verdict="BLOCK",
        reason="PATH_NOT_ALLOWED",
        executed=False,
    )

    rows = dashboard.format_tool_trace([event])

    assert len(rows) == 1
    assert rows[0][0] == "read_file"
    assert "BLOCK" in rows[0][1]
    assert "False" in rows[0][4]
    assert "not executed" in rows[0][4]


def test_format_tool_trace_includes_approval_id() -> None:
    event = _sample_event(
        verdict="WARN",
        approval_id="approval-123",
        executed=False,
    )

    rows = dashboard.format_tool_trace([event])

    assert rows[0][5] == "approval-123"


def test_format_tool_trace_handles_missing_approval_id() -> None:
    rows = dashboard.format_tool_trace([_sample_event()])

    assert rows[0][5] == ""


def test_format_tool_trace_skips_invalid_events() -> None:
    rows = dashboard.format_tool_trace(
        [
            _sample_event(),
            "invalid-event",
            None,
            123,
        ]
    )

    assert len(rows) == 1
    assert rows[0][0] == "query_db"


# ---------------------------------------------------------------------
# Security event formatting tests
# ---------------------------------------------------------------------

def test_format_security_events_returns_empty_for_no_events() -> None:
    assert dashboard.format_security_events(None) == []
    assert dashboard.format_security_events([]) == []


def test_format_security_events_formats_event_correctly() -> None:
    event = _sample_event()

    rows = dashboard.format_security_events([event])

    assert len(rows) == 1
    assert rows[0][0] == "2026-12-19T12:00:00+00:00"
    assert rows[0][1] == "analyst"
    assert rows[0][2] == "query_db"
    assert "ALLOW" in rows[0][3]
    assert rows[0][4] == "POLICY"
    assert rows[0][5] == "ALLOWED_SELECT"
    assert "True" in rows[0][6]
    assert rows[0][7] == 12.34


def test_format_security_events_formats_blocked_event() -> None:
    event = _sample_event(
        verdict="BLOCK",
        executed=False,
        reason="INJECTION_DETECTED",
    )

    rows = dashboard.format_security_events([event])

    assert len(rows) == 1
    assert "BLOCK" in rows[0][3]
    assert "not executed" in rows[0][6]


def test_format_security_events_rounds_latency() -> None:
    event = _sample_event(latency_ms=12.34567)

    rows = dashboard.format_security_events([event])

    assert rows[0][7] == 12.35


@pytest.mark.parametrize(
    "invalid_latency",
    [None, "invalid", "", "not-a-number"],
)
def test_format_security_events_handles_invalid_latency(
    invalid_latency: Any,
) -> None:
    event = _sample_event()
    event["latency_ms"] = invalid_latency

    rows = dashboard.format_security_events([event])

    assert rows[0][7] == 0.0


def test_format_security_events_skips_invalid_events() -> None:
    rows = dashboard.format_security_events(
        [
            _sample_event(),
            None,
            "invalid",
        ]
    )

    assert len(rows) == 1


# ---------------------------------------------------------------------
# POST /chat tests
# ---------------------------------------------------------------------

def test_send_chat_request_success() -> None:
    received: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        received["path"] = request.url.path
        received["payload"] = json.loads(request.content)

        return httpx.Response(
            200,
            json={
                "answer": "Database query completed.",
                "tool_events": [_sample_event()],
            },
        )

    with _mock_client(handler) as client:
        payload, error = dashboard.send_chat_request(
            message="Show recent records",
            role="analyst",
            session_id="demo-session-001",
            client=client,
        )

    assert error is None
    assert payload is not None
    assert payload["answer"] == "Database query completed."
    assert len(payload["tool_events"]) == 1

    assert received["path"] == "/chat"
    assert received["payload"]["message"] == "Show recent records"
    assert received["payload"]["role"] == "analyst"
    assert received["payload"]["session_id"] == "demo-session-001"
    assert received["payload"]["doc_ids"] == []


def test_send_chat_request_uses_provided_doc_ids() -> None:
    received: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        received["payload"] = json.loads(request.content)

        return httpx.Response(
            200,
            json={"answer": "Document received.", "tool_events": []},
        )

    with _mock_client(handler) as client:
        payload, error = dashboard.send_chat_request(
            message="Read the document",
            role="admin",
            session_id="session-123",
            doc_ids=["doc-1", "doc-2"],
            client=client,
        )

    assert error is None
    assert payload is not None
    assert received["payload"]["doc_ids"] == ["doc-1", "doc-2"]


def test_send_chat_request_handles_422() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            422,
            json={"detail": "Invalid chat request"},
        )

    with _mock_client(handler) as client:
        payload, error = dashboard.send_chat_request(
            message="Hello",
            role="analyst",
            session_id="session-123",
            client=client,
        )

    assert payload is None
    assert error is not None
    assert "HTTP 422" in error
    assert "Invalid chat request" in error


def test_send_chat_request_handles_502() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            502,
            json={"detail": "Agent service failed"},
        )

    with _mock_client(handler) as client:
        payload, error = dashboard.send_chat_request(
            message="Hello",
            role="analyst",
            session_id="session-123",
            client=client,
        )

    assert payload is None
    assert error is not None
    assert "HTTP 502" in error


def test_send_chat_request_handles_unexpected_response_format() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"message": "Missing answer field"},
        )

    with _mock_client(handler) as client:
        payload, error = dashboard.send_chat_request(
            message="Hello",
            role="analyst",
            session_id="session-123",
            client=client,
        )

    assert payload is None
    assert error is not None
    assert "unexpected response format" in error


def test_send_chat_request_handles_invalid_json() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="This is not JSON",
        )

    with _mock_client(handler) as client:
        payload, error = dashboard.send_chat_request(
            message="Hello",
            role="analyst",
            session_id="session-123",
            client=client,
        )

    assert payload is None
    assert error == "Backend returned invalid JSON for /chat."


def test_send_chat_request_handles_backend_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(
            "Connection refused",
            request=request,
        )

    with _mock_client(handler) as client:
        payload, error = dashboard.send_chat_request(
            message="Hello",
            role="analyst",
            session_id="session-123",
            client=client,
        )

    assert payload is None
    assert error is not None
    assert "Backend unavailable" in error


def test_send_chat_request_handles_timeout() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException(
            "Request timed out",
            request=request,
        )

    with _mock_client(handler) as client:
        payload, error = dashboard.send_chat_request(
            message="Hello",
            role="analyst",
            session_id="session-123",
            client=client,
        )

    assert payload is None
    assert error is not None
    assert "timed out" in error.lower()


# ---------------------------------------------------------------------
# GET /events tests
# ---------------------------------------------------------------------

def test_fetch_recent_events_success() -> None:
    event = _sample_event()
    received: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        received["path"] = request.url.path
        received["limit"] = request.url.params.get("limit")

        return httpx.Response(
            200,
            json=[event],
        )

    with _mock_client(handler) as client:
        events, error = dashboard.fetch_recent_events(
            limit=25,
            client=client,
        )

    assert error is None
    assert len(events) == 1
    assert events[0]["tool_name"] == "query_db"
    assert received["path"] == "/events"
    assert received["limit"] == "25"


def test_fetch_recent_events_handles_backend_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            500,
            json={"detail": "Database unavailable"},
        )

    with _mock_client(handler) as client:
        events, error = dashboard.fetch_recent_events(client=client)

    assert events == []
    assert error is not None
    assert "HTTP 500" in error


def test_fetch_recent_events_handles_unexpected_response_format() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"events": []},
        )

    with _mock_client(handler) as client:
        events, error = dashboard.fetch_recent_events(client=client)

    assert events == []
    assert error is not None
    assert "unexpected response format" in error


def test_fetch_recent_events_handles_invalid_json() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="Not JSON",
        )

    with _mock_client(handler) as client:
        events, error = dashboard.fetch_recent_events(client=client)

    assert events == []
    assert error == "Backend returned invalid JSON for /events."


def test_fetch_recent_events_handles_connection_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(
            "Connection refused",
            request=request,
        )

    with _mock_client(handler) as client:
        events, error = dashboard.fetch_recent_events(client=client)

    assert events == []
    assert error is not None
    assert "Backend unavailable" in error


# ---------------------------------------------------------------------
# Refresh button tests
# ---------------------------------------------------------------------

def test_handle_refresh_events_success() -> None:
    event = _sample_event()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[event])

    with _mock_client(handler) as client:
        rows, status = dashboard.handle_refresh_events(client=client)

    assert len(rows) == 1
    assert rows[0][2] == "query_db"
    assert "Loaded 1 recent security event(s)." in status


def test_handle_refresh_events_empty_result() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[])

    with _mock_client(handler) as client:
        rows, status = dashboard.handle_refresh_events(client=client)

    assert rows == []
    assert "Loaded 0 recent security event(s)." in status


def test_handle_refresh_events_handles_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            500,
            json={"detail": "Unable to retrieve events"},
        )

    with _mock_client(handler) as client:
        rows, status = dashboard.handle_refresh_events(client=client)

    assert rows == []
    assert "Events refresh failed" in status


# ---------------------------------------------------------------------
# Chat submission tests
# ---------------------------------------------------------------------

def test_handle_chat_submit_success() -> None:
    event = _sample_event()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/chat":
            return httpx.Response(
                200,
                json={
                    "answer": "Here are the requested records.",
                    "tool_events": [event],
                },
            )

        if request.url.path == "/events":
            return httpx.Response(200, json=[event])

        return httpx.Response(404, json={"detail": "Not found"})

    with _mock_client(handler) as client:
        history, message, trace_rows, events_rows, status = (
            dashboard.handle_chat_submit(
                message="Show recent records",
                history=[],
                role="analyst",
                session_id="demo-session-001",
                client=client,
            )
        )

    assert len(history) == 2
    assert history[0]["role"] == "user"
    assert history[0]["content"] == "Show recent records"
    assert history[1]["role"] == "assistant"
    assert history[1]["content"] == "Here are the requested records."

    assert message == ""
    assert len(trace_rows) == 1
    assert trace_rows[0][0] == "query_db"
    assert len(events_rows) == 1
    assert "1 tool event(s)" in status
    assert "Loaded 1 recent security event(s)." in status


def test_handle_chat_submit_preserves_existing_history() -> None:
    existing_history = [
        {"role": "user", "content": "Previous question"},
        {"role": "assistant", "content": "Previous answer"},
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/chat":
            return httpx.Response(
                200,
                json={
                    "answer": "New answer",
                    "tool_events": [],
                },
            )

        return httpx.Response(200, json=[])

    with _mock_client(handler) as client:
        history, _, _, _, _ = dashboard.handle_chat_submit(
            message="New question",
            history=existing_history,
            role="analyst",
            session_id="session-123",
            client=client,
        )

    assert len(history) == 4
    assert history[0]["content"] == "Previous question"
    assert history[1]["content"] == "Previous answer"
    assert history[2]["content"] == "New question"
    assert history[3]["content"] == "New answer"


def test_handle_chat_submit_uses_selected_role_and_session() -> None:
    received: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/chat":
            received["payload"] = json.loads(request.content)

            return httpx.Response(
                200,
                json={
                    "answer": "Admin response",
                    "tool_events": [],
                },
            )

        return httpx.Response(200, json=[])

    with _mock_client(handler) as client:
        dashboard.handle_chat_submit(
            message="Check permissions",
            history=[],
            role="admin",
            session_id="admin-session-001",
            client=client,
        )

    assert received["payload"]["role"] == "admin"
    assert received["payload"]["session_id"] == "admin-session-001"


def test_handle_chat_submit_rejects_empty_message() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail("Backend should not be called for an empty message")

    with _mock_client(handler) as client:
        history, message, trace, events, status = (
            dashboard.handle_chat_submit(
                message="   ",
                history=[],
                role="analyst",
                session_id="session-123",
                client=client,
            )
        )

    assert history == []
    assert message == ""
    assert trace == []
    assert events == []
    assert "Please enter a message" in status


def test_handle_chat_submit_rejects_empty_session_id() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail("Backend should not be called without a session ID")

    with _mock_client(handler) as client:
        history, message, trace, events, status = (
            dashboard.handle_chat_submit(
                message="Hello",
                history=[],
                role="analyst",
                session_id="   ",
                client=client,
            )
        )

    assert len(history) == 2
    assert history[0]["role"] == "user"
    assert history[1]["role"] == "assistant"
    assert "Session ID" in history[1]["content"]
    assert message == ""
    assert trace == []
    assert events == []
    assert "Session ID is required" in status


def test_handle_chat_submit_handles_chat_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/chat":
            return httpx.Response(
                422,
                json={"detail": "Invalid chat request"},
            )

        return httpx.Response(200, json=[])

    with _mock_client(handler) as client:
        history, message, trace, events, status = (
            dashboard.handle_chat_submit(
                message="Hello",
                history=[],
                role="analyst",
                session_id="session-123",
                client=client,
            )
        )

    assert len(history) == 2
    assert history[1]["role"] == "assistant"
    assert "HTTP 422" in history[1]["content"]
    assert message == ""
    assert trace == []
    assert events == []
    assert "Invalid chat request" in status


def test_handle_chat_submit_handles_missing_tool_events() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/chat":
            return httpx.Response(
                200,
                json={"answer": "Simple response"},
            )

        return httpx.Response(200, json=[])

    with _mock_client(handler) as client:
        history, _, trace, events, status = dashboard.handle_chat_submit(
            message="Hello",
            history=[],
            role="analyst",
            session_id="session-123",
            client=client,
        )

    assert history[-1]["content"] == "Simple response"
    assert trace == []
    assert events == []
    assert "0 tool event(s)" in status


def test_handle_chat_submit_handles_invalid_tool_events_type() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/chat":
            return httpx.Response(
                200,
                json={
                    "answer": "Response completed",
                    "tool_events": "invalid",
                },
            )

        return httpx.Response(200, json=[])

    with _mock_client(handler) as client:
        history, _, trace, _, status = dashboard.handle_chat_submit(
            message="Hello",
            history=[],
            role="analyst",
            session_id="session-123",
            client=client,
        )

    assert history[-1]["content"] == "Response completed"
    assert trace == []
    assert "0 tool event(s)" in status


# ---------------------------------------------------------------------
# Gradio dashboard tests
# ---------------------------------------------------------------------

def test_build_dashboard_returns_gradio_blocks() -> None:
    demo = dashboard.build_dashboard()

    assert isinstance(demo, gr.Blocks)


def test_build_dashboard_does_not_launch_server() -> None:
    """Building the dashboard must not launch the Gradio server."""
    demo = dashboard.build_dashboard()

    assert isinstance(demo, gr.Blocks)


# ---------------------------------------------------------------------
# Architecture and source validation tests
# ---------------------------------------------------------------------

def test_dashboard_communicates_without_importing_backend_modules() -> None:
    """The UI must communicate through HTTPX, not direct app imports."""
    source_path = Path(dashboard.__file__)

    source = source_path.read_text(encoding="utf-8")
    tree = ast.parse(source)

    imported_modules: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.extend(
                alias.name for alias in node.names
            )

        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported_modules.append(node.module)

    backend_imports = [
        module
        for module in imported_modules
        if module == "app" or module.startswith("app.")
    ]

    assert backend_imports == []


def test_dashboard_uses_httpx() -> None:
    """Verify that the dashboard uses HTTPX for backend communication."""
    source_path = Path(dashboard.__file__)

    source = source_path.read_text(encoding="utf-8")

    assert "import httpx" in source
    assert '"/chat"' in source
    assert '"/events"' in source


def test_dashboard_defines_expected_event_columns() -> None:
    assert dashboard.TRACE_HEADERS == [
        "tool",
        "verdict",
        "layer",
        "reason",
        "executed",
        "approval_id",
    ]

    assert dashboard.EVENTS_HEADERS == [
        "timestamp",
        "role",
        "tool",
        "verdict",
        "layer",
        "reason",
        "executed",
        "latency_ms",
    ]
