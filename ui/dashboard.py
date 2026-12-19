"""Gradio Blocks dashboard for AgentShield chat and security events.

Communicates exclusively with the FastAPI backend via HTTPX (no app.* imports).
"""

from __future__ import annotations

import html
import os
from pathlib import Path
from typing import Any

import gradio as gr
import httpx
from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env")

DEFAULT_API_URL = "http://127.0.0.1:8000"
DEFAULT_SESSION_ID = "demo-session-001"
DEFAULT_ROLE = "analyst"
DEFAULT_EVENTS_LIMIT = 50
REQUEST_TIMEOUT_SECONDS = 60.0

TRACE_HEADERS = [
    "tool",
    "verdict",
    "layer",
    "reason",
    "executed",
    "approval_id",
]
TRACE_DATATYPES = ["str", "html", "str", "str", "html", "str"]

EVENTS_HEADERS = [
    "timestamp",
    "role",
    "tool",
    "verdict",
    "layer",
    "reason",
    "executed",
    "latency_ms",
]
EVENTS_DATATYPES = ["str", "str", "str", "html", "str", "str", "html", "number"]

_VERDICT_STYLES: dict[str, tuple[str, str, str]] = {
    "ALLOW": ("#166534", "#dcfce7", "#86efac"),
    "BLOCK": ("#991b1b", "#fee2e2", "#fca5a5"),
    "WARN": ("#92400e", "#fef3c7", "#fcd34d"),
}

CUSTOM_CSS = """
.agentshield-header {
    padding: 0.75rem 1rem;
    border-radius: 10px;
    border: 1px solid #d1d5db;
    margin-bottom: 0.5rem;
}
.agentshield-badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 0.8rem;
    letter-spacing: 0.03em;
    border: 1px solid transparent;
    white-space: nowrap;
}
.agentshield-exec-no {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-weight: 600;
    font-size: 0.78rem;
    color: #7f1d1d;
    background: #fef2f2;
    border: 1px solid #fecaca;
    white-space: nowrap;
}
.agentshield-exec-yes {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-weight: 600;
    font-size: 0.78rem;
    color: #14532d;
    background: #f0fdf4;
    border: 1px solid #bbf7d0;
    white-space: nowrap;
}
.agentshield-status {
    font-size: 0.88rem;
    color: #374151;
}
"""


def get_api_url(api_url: str | None = None) -> str:
    """Return the configured FastAPI base URL without a trailing slash."""
    raw = api_url if api_url is not None else os.getenv("API_URL", DEFAULT_API_URL)
    return (raw or DEFAULT_API_URL).strip().rstrip("/")


def extract_error_detail(response: httpx.Response) -> str:
    """Extract a concise, human-readable error detail from a FastAPI response."""
    try:
        payload = response.json()
    except ValueError:
        text = response.text.strip()
        return text[:300] if text else f"HTTP {response.status_code}"

    if isinstance(payload, dict) and "detail" in payload:
        detail = payload["detail"]
        if isinstance(detail, str) and detail.strip():
            return detail.strip()
        if isinstance(detail, list) and detail:
            parts: list[str] = []
            for item in detail:
                if isinstance(item, dict):
                    loc = ".".join(str(p) for p in item.get("loc", []) if p != "body")
                    msg = str(item.get("msg", "Invalid value"))
                    parts.append(f"{loc}: {msg}" if loc else msg)
                else:
                    parts.append(str(item))
            return "; ".join(parts)
    return f"HTTP {response.status_code}"


def format_http_error(response: httpx.Response) -> str:
    """Format HTTP error status codes (including 422 and 502) into readable messages."""
    detail = extract_error_detail(response)
    if response.status_code == 422:
        return f"Request validation failed (HTTP 422): {detail}"
    if response.status_code == 502:
        return f"Agent or upstream service error (HTTP 502): {detail}"
    return f"Backend returned an error (HTTP {response.status_code}): {detail}"


def format_verdict_badge(verdict: Any) -> str:
    """Render an accessible HTML badge with explicit verdict text and color coding."""
    text = str(verdict or "UNKNOWN").upper()
    escaped = html.escape(text)
    fg, bg, border = _VERDICT_STYLES.get(text, ("#374151", "#f3f4f6", "#d1d5db"))
    return (
        f'<span class="agentshield-badge" '
        f'style="color:{fg};background:{bg};border-color:{border};">'
        f"{escaped}</span>"
    )


def format_executed_cell(executed: Any, verdict: Any = "") -> str:
    """Render execution state clearly, highlighting executed=False on BLOCK/WARN."""
    is_executed = bool(executed)
    verdict_text = str(verdict or "").upper()
    if is_executed:
        return '<span class="agentshield-exec-yes">True</span>'
    if verdict_text in {"BLOCK", "WARN"}:
        return '<span class="agentshield-exec-no">False (not executed)</span>'
    return "<span>False</span>"


def _event_tool_name(event: dict[str, Any]) -> str:
    """Read tool name from a backend ToolEvent payload."""
    return str(event.get("tool_name") or event.get("tool") or "")


def format_tool_trace(tool_events: list[dict[str, Any]] | None) -> list[list[Any]]:
    """Format tool_events from POST /chat for the Last Request Tool Trace table."""
    if not tool_events:
        return []
    rows: list[list[Any]] = []
    for event in tool_events:
        if not isinstance(event, dict):
            continue
        verdict = event.get("verdict", "")
        approval_id = event.get("approval_id")
        rows.append(
            [
                _event_tool_name(event),
                format_verdict_badge(verdict),
                str(event.get("layer") or ""),
                str(event.get("reason") or ""),
                format_executed_cell(event.get("executed", False), verdict),
                "" if approval_id is None else str(approval_id),
            ]
        )
    return rows


def format_security_events(events: list[dict[str, Any]] | None) -> list[list[Any]]:
    """Format events from GET /events for the Recent Security Events table."""
    if not events:
        return []
    rows: list[list[Any]] = []
    for event in events:
        if not isinstance(event, dict):
            continue
        verdict = event.get("verdict", "")
        raw_latency = event.get("latency_ms", 0.0)
        try:
            latency = round(float(raw_latency), 2)
        except (TypeError, ValueError):
            latency = 0.0
        rows.append(
            [
                str(event.get("timestamp") or ""),
                str(event.get("role") or ""),
                _event_tool_name(event),
                format_verdict_badge(verdict),
                str(event.get("layer") or ""),
                str(event.get("reason") or ""),
                format_executed_cell(event.get("executed", False), verdict),
                latency,
            ]
        )
    return rows


def _make_client(client: httpx.Client | None, api_url: str) -> tuple[httpx.Client, bool]:
    """Reuse an injected HTTPX client or create a short-lived one."""
    if client is not None:
        return client, False
    return httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS), True


def send_chat_request(
    message: str,
    role: str,
    session_id: str,
    doc_ids: list[str] | None = None,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """POST /chat to the FastAPI backend and return (payload, error_message)."""
    base_url = get_api_url(api_url)
    payload = {
        "message": message,
        "role": role,
        "session_id": session_id,
        "doc_ids": list(doc_ids) if doc_ids else [],
    }
    http_client, should_close = _make_client(client, base_url)
    try:
        response = http_client.post("/chat", json=payload)
        if response.status_code >= 400:
            return None, format_http_error(response)
        data = response.json()
        if not isinstance(data, dict) or "answer" not in data:
            return None, "Backend returned an unexpected response format for /chat."
        return data, None
    except httpx.TimeoutException:
        return None, f"Backend request timed out while contacting {base_url}/chat."
    except httpx.ConnectError:
        return (
            None,
            f"Backend unavailable at {base_url}. Ensure the FastAPI server is running and try again.",
        )
    except httpx.RequestError:
        return (
            None,
            f"Unable to reach the backend at {base_url}. Check that the API server is running.",
        )
    except ValueError:
        return None, "Backend returned invalid JSON for /chat."
    finally:
        if should_close:
            http_client.close()


def fetch_recent_events(
    limit: int = DEFAULT_EVENTS_LIMIT,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """GET /events?limit=<limit> from the FastAPI backend and return (events, error_message)."""
    base_url = get_api_url(api_url)
    http_client, should_close = _make_client(client, base_url)
    try:
        response = http_client.get("/events", params={"limit": limit})
        if response.status_code >= 400:
            return [], format_http_error(response)
        data = response.json()
        if not isinstance(data, list):
            return [], "Backend returned an unexpected response format for /events."
        return data, None
    except httpx.TimeoutException:
        return [], f"Timed out while loading events from {base_url}/events."
    except httpx.ConnectError:
        return [], f"Backend unavailable at {base_url} while loading security events."
    except httpx.RequestError:
        return [], f"Unable to load security events from {base_url}."
    except ValueError:
        return [], "Backend returned invalid JSON for /events."
    finally:
        if should_close:
            http_client.close()


def handle_refresh_events(
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[list[list[Any]], str]:
    """Fetch and format the Recent Security Events table."""
    events, error = fetch_recent_events(
        limit=DEFAULT_EVENTS_LIMIT,
        api_url=api_url,
        client=client,
    )
    if error:
        return [], f"Events refresh failed: {error}"
    return format_security_events(events), f"Loaded {len(events)} recent security event(s)."


def handle_chat_submit(
    message: str,
    history: list[dict[str, Any]] | None,
    role: str,
    session_id: str,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[list[dict[str, Any]], str, list[list[Any]], list[list[Any]], str]:
    """Handle Send/Enter action: call POST /chat, update trace, and refresh /events."""
    chat_history = list(history) if history else []
    cleaned_message = (message or "").strip()
    cleaned_session = (session_id or "").strip()
    selected_role = (role or DEFAULT_ROLE).strip()

    if not cleaned_message:
        return (
            chat_history,
            "",
            [],
            [],
            "Please enter a message before sending.",
        )

    if not cleaned_session:
        chat_history.append({"role": "user", "content": cleaned_message})
        chat_history.append(
            {
                "role": "assistant",
                "content": "Please provide a non-empty Session ID before sending.",
            }
        )
        return (
            chat_history,
            "",
            [],
            [],
            "Session ID is required.",
        )

    chat_history.append({"role": "user", "content": cleaned_message})

    chat_payload, chat_error = send_chat_request(
        message=cleaned_message,
        role=selected_role,
        session_id=cleaned_session,
        doc_ids=[],
        api_url=api_url,
        client=client,
    )

    if chat_error:
        chat_history.append({"role": "assistant", "content": chat_error})
        trace_rows: list[list[Any]] = []
        events_rows, events_status = handle_refresh_events(
            api_url=api_url,
            client=client,
        )
        status = f"{chat_error} | {events_status}"
        return chat_history, "", trace_rows, events_rows, status

    answer = str(chat_payload.get("answer", "")) if chat_payload else ""
    tool_events = chat_payload.get("tool_events", []) if chat_payload else []
    if not isinstance(tool_events, list):
        tool_events = []

    chat_history.append({"role": "assistant", "content": answer})
    trace_rows = format_tool_trace(tool_events)
    events_rows, events_status = handle_refresh_events(
        api_url=api_url,
        client=client,
    )
    status = f"Last request returned {len(tool_events)} tool event(s). {events_status}"
    return chat_history, "", trace_rows, events_rows, status


def build_dashboard() -> gr.Blocks:
    """Build and return the AgentShield Gradio Blocks dashboard."""
    api_url = get_api_url()

    with gr.Blocks(title="AgentShield Security Dashboard") as demo:
        gr.Markdown(
            f"""
            <div class="agentshield-header">
              <h2 style="margin:0;">AgentShield — Security Dashboard</h2>
              <p style="margin:0.25rem 0 0 0;">
                Zero-trust runtime security monitor for AI agents &nbsp;|&nbsp;
                Backend: <code>{html.escape(api_url)}</code> &nbsp;|&nbsp;
                Verdicts:
                {format_verdict_badge("ALLOW")}
                {format_verdict_badge("BLOCK")}
                {format_verdict_badge("WARN")}
              </p>
            </div>
            """
        )

        with gr.Row():
            with gr.Column(scale=5):
                gr.Markdown("### Chat")
                with gr.Row():
                    role_dropdown = gr.Dropdown(
                        choices=["analyst", "admin"],
                        value=DEFAULT_ROLE,
                        label="Role",
                        interactive=True,
                        scale=1,
                    )
                    session_box = gr.Textbox(
                        value=DEFAULT_SESSION_ID,
                        label="Session ID",
                        placeholder="demo-session-001",
                        interactive=True,
                        scale=2,
                    )

                chatbot = gr.Chatbot(
                    value=[],
                    label="Agent Conversation",
                    height=440,
                    sanitize_html=True,
                )

                with gr.Row():
                    message_box = gr.Textbox(
                        label="Message",
                        placeholder="Ask the agent a question...",
                        lines=2,
                        scale=4,
                    )
                    send_btn = gr.Button("Send", variant="primary", scale=1)

            with gr.Column(scale=7):
                gr.Markdown("### Security Events")

                trace_table = gr.Dataframe(
                    value=[],
                    headers=TRACE_HEADERS,
                    datatype=TRACE_DATATYPES,
                    column_count=len(TRACE_HEADERS),
                    label="Last Request Tool Trace",
                    interactive=False,
                    wrap=True,
                    max_height=220,
                )

                with gr.Row():
                    gr.Markdown("#### Recent Security Events")
                    refresh_btn = gr.Button("Refresh", size="sm")

                events_table = gr.Dataframe(
                    value=[],
                    headers=EVENTS_HEADERS,
                    datatype=EVENTS_DATATYPES,
                    column_count=len(EVENTS_HEADERS),
                    label="Recent Security Events",
                    interactive=False,
                    wrap=True,
                    max_height=300,
                    show_search="search",
                )

                status_md = gr.Markdown(
                    value="Ready.",
                    elem_classes=["agentshield-status"],
                )

        submit_inputs = [message_box, chatbot, role_dropdown, session_box]
        submit_outputs = [chatbot, message_box, trace_table, events_table, status_md]

        send_btn.click(
            fn=handle_chat_submit,
            inputs=submit_inputs,
            outputs=submit_outputs,
        )
        message_box.submit(
            fn=handle_chat_submit,
            inputs=submit_inputs,
            outputs=submit_outputs,
        )
        refresh_btn.click(
            fn=handle_refresh_events,
            inputs=[],
            outputs=[events_table, status_md],
        )

    return demo


def main() -> None:
    """Launch the Gradio dashboard server."""
    demo = build_dashboard()
    demo.launch(
        theme=gr.themes.Soft(),
        css=CUSTOM_CSS,
        server_name="127.0.0.1",
        server_port=7860,
    )


if __name__ == "__main__":
    main()
