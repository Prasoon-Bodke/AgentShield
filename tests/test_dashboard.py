"""Unit tests for ui/dashboard.py (Gradio chat and security events dashboard)."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import httpx
import pytest

from ui import dashboard


def _mock_client(handler: Any) -> httpx.Client:
    """Create an httpx.Client backed by a MockTransport handler."""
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
    """Build a synthetic ToolEvent dictionary matching backend contract."""
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "session_id": "demo-session-001",
        "role": role,
        "tool_name": tool_name,
        "tool_args_summary": "{}",
        "verdict": verdict,
        "layer": layer,
        "reason": reason,
        "executed": executed,
        "approval_id": approval_id,
        "latency_ms": latency_ms,
        "result": None,
        "error": None,
    }


def test_dashboard_never_imports_app_modules() -> None:
    """Ensure ui/dashboard.py preserves the real HTTP boundary (no app.* imports)."""
    source_path = Path(__file__).resolve().parent.parent / "ui" / "dashboard.py"
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("app"), f"Forbidden import: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("app"), f"Forbidden import: {node.module}"


def test_normal_chat_request_and_events_refresh() -> None:
    """Normal chat POST /chat updates history, tool trace, and refreshes GET /events."""
    recorded: list[tuple[str, str, dict[str, Any] | None]] = []
    allow_event = _sample_event(verdict="ALLOW", executed=True)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/chat":
            import json

            body = json.loads(request.content.decode("utf-8"))
            recorded.append((request.method, request.url.path, body))
            return httpx.Response(
                200,
                json={"answer": "Found 1 customer.", "tool_events": [allow_event]},
            )
        if request.method == "GET" and request.url.path == "/events":
            recorded.append((request.method, str(request.url.path) + f"?{request.url.query.decode()}", None))
            return httpx.Response(200, json=[allow_event])
        return httpx.Response(404)

    with _mock_client(handler) as client:
        history, cleared_msg, trace_rows, event_rows, status = dashboard.handle_chat_submit(
            message="List customers",
            history=[],
            role="admin",
            session_id="sess-42",
            client=client,
        )

    assert cleared_msg == ""
    assert history == [
        {"role": "user", "content": "List customers"},
        {"role": "assistant", "content": "Found 1 customer."},
    ]
    assert recorded[0] == (
        "POST",
        "/chat",
        {
            "message": "List customers",
            "role": "admin",
            "session_id": "sess-42",
            "doc_ids": [],
        },
    )
    assert recorded[1] == ("GET", "/events?limit=50", None)
    assert len(trace_rows) == 1
    assert len(event_rows) == 1
    assert "ALLOW" in trace_rows[0][1]
    assert "True" in trace_rows[0][4]
    assert "1 tool event(s)" in status


def test_allow_block_warn_badges_and_executed_false_visibility() -> None:
    """Verdict badges include color and explicit text; BLOCK/WARN executed=False is clear."""
    allow_badge = dashboard.format_verdict_badge("ALLOW")
    block_badge = dashboard.format_verdict_badge("BLOCK")
    warn_badge = dashboard.format_verdict_badge("WARN")

    assert "ALLOW" in allow_badge and "#dcfce7" in allow_badge
    assert "BLOCK" in block_badge and "#fee2e2" in block_badge
    assert "WARN" in warn_badge and "#fef3c7" in warn_badge

    block_exec = dashboard.format_executed_cell(False, "BLOCK")
    warn_exec = dashboard.format_executed_cell(False, "WARN")
    allow_exec = dashboard.format_executed_cell(True, "ALLOW")

    assert "False (not executed)" in block_exec
    assert "False (not executed)" in warn_exec
    assert "True" in allow_exec


def test_verdict_badge_escapes_html() -> None:
    """Unknown verdict text is HTML-escaped to prevent XSS inside Dataframe cells."""
    badge = dashboard.format_verdict_badge("<script>alert(1)</script>")
    assert "<script>" not in badge
    assert "&lt;SCRIPT&gt;" in badge


def test_manual_refresh_button_fetches_events() -> None:
    """handle_refresh_events calls GET /events?limit=50 and formats rows."""
    block_event = _sample_event(
        verdict="BLOCK",
        layer="SQL",
        reason="DISALLOWED_TABLE",
        executed=False,
        latency_ms=4.5,
    )
    seen_queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_queries.append(f"{request.url.path}?{request.url.query.decode()}")
        return httpx.Response(200, json=[block_event])

    with _mock_client(handler) as client:
        rows, status = dashboard.handle_refresh_events(client=client)

    assert seen_queries == ["/events?limit=50"]
    assert len(rows) == 1
    assert "BLOCK" in rows[0][3]
    assert "False (not executed)" in rows[0][6]
    assert rows[0][7] == 4.5
    assert "Loaded 1" in status


def test_multiple_tool_events_and_warn_approval_id() -> None:
    """Multiple tool events render in order with approval_id preserved for WARN."""
    events = [
        _sample_event(event_id="e1", tool_name="read_file", verdict="ALLOW", executed=True),
        _sample_event(
            event_id="e2",
            tool_name="query_db",
            verdict="BLOCK",
            layer="SQL",
            reason="MUTATION_NOT_ALLOWED",
            executed=False,
        ),
        _sample_event(
            event_id="e3",
            tool_name="query_db",
            verdict="WARN",
            layer="JUDGE",
            reason="UNSURE_INTENT",
            executed=False,
            approval_id="demo-approval-001",
        ),
    ]

    rows = dashboard.format_tool_trace(events)
    assert len(rows) == 3
    assert rows[0][0] == "read_file" and "ALLOW" in rows[0][1]
    assert rows[1][0] == "query_db" and "BLOCK" in rows[1][1] and "False (not executed)" in rows[1][4]
    assert rows[2][5] == "demo-approval-001" and "WARN" in rows[2][1] and "False (not executed)" in rows[2][4]


def test_empty_tool_events() -> None:
    """Empty tool_events list produces an empty trace table without errors."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/chat":
            return httpx.Response(200, json={"answer": "No tool used.", "tool_events": []})
        return httpx.Response(200, json=[])

    with _mock_client(handler) as client:
        history, _, trace_rows, event_rows, status = dashboard.handle_chat_submit(
            message="Hello",
            history=[],
            role="analyst",
            session_id="demo-session-001",
            client=client,
        )

    assert history[-1] == {"role": "assistant", "content": "No tool used."}
    assert trace_rows == []
    assert event_rows == []
    assert "0 tool event(s)" in status


def test_backend_unavailable_returns_readable_message() -> None:
    """Connection errors never crash and show a readable message in chat."""
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    with _mock_client(handler) as client:
        history, _, trace_rows, event_rows, status = dashboard.handle_chat_submit(
            message="Hi",
            history=[],
            role="analyst",
            session_id="demo-session-001",
            client=client,
        )

    assistant_msg = history[-1]["content"]
    assert "Backend unavailable" in assistant_msg
    assert "Traceback" not in assistant_msg
    assert trace_rows == []
    assert event_rows == []
    assert "Events refresh failed" in status


def test_http_422_error_handling() -> None:
    """HTTP 422 FastAPI validation errors render cleanly without stack traces."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/chat":
            return httpx.Response(
                422,
                json={
                    "detail": [
                        {
                            "loc": ["body", "role"],
                            "msg": "Input should be 'analyst' or 'admin'",
                        }
                    ]
                },
            )
        return httpx.Response(200, json=[])

    with _mock_client(handler) as client:
        history, _, trace_rows, _, _ = dashboard.handle_chat_submit(
            message="Hi",
            history=[],
            role="guest",
            session_id="demo-session-001",
            client=client,
        )

    assistant_msg = history[-1]["content"]
    assert "HTTP 422" in assistant_msg
    assert "role" in assistant_msg
    assert "Traceback" not in assistant_msg
    assert trace_rows == []


def test_http_502_error_handling() -> None:
    """HTTP 502 upstream/agent errors render cleanly without stack traces."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/chat":
            return httpx.Response(502, json={"detail": "GROQ_API_KEY is missing."})
        return httpx.Response(200, json=[])

    with _mock_client(handler) as client:
        history, _, trace_rows, _, _ = dashboard.handle_chat_submit(
            message="Hi",
            history=[],
            role="analyst",
            session_id="demo-session-001",
            client=client,
        )

    assistant_msg = history[-1]["content"]
    assert "HTTP 502" in assistant_msg
    assert "GROQ_API_KEY is missing." in assistant_msg
    assert "Traceback" not in assistant_msg
    assert trace_rows == []


def test_build_dashboard_creates_gradio_blocks() -> None:
    """build_dashboard returns a Gradio Blocks instance compatible with installed version."""
    import gradio as gr

    demo = dashboard.build_dashboard()
    assert isinstance(demo, gr.Blocks)
