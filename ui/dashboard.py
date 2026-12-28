"""AgentShield Gradio Dashboard v2: authenticated sessions, live trace, audit chain, uploads, approvals and red-team tests.

The UI communicates exclusively with the FastAPI backend through HTTPX.
It intentionally does not import any app.* modules.
"""
from __future__ import annotations

import html
import json
import mimetypes
import os
from pathlib import Path
from typing import Any

import gradio as gr
import httpx
import pandas as pd
from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env")

DEFAULT_API_URL = "http://127.0.0.1:8000"
DEFAULT_LOGIN_ROLE = "analyst"
DEFAULT_EVENTS_LIMIT = 50
LIVE_POLL_INTERVAL_SECONDS = 4.0
APPROVAL_POLL_INTERVAL_SECONDS = 5.0
REQUEST_TIMEOUT_SECONDS = 60.0
DEFAULT_ATTACK_RESULTS_PATH = Path(__file__).resolve().parent.parent / "reports" / "attack_results.json"

LATENCY_HEADERS = ["layer", "count", "avg_latency_ms", "p95_latency_ms"]
LATENCY_DATATYPES = ["str", "number", "number", "number"]
ATTACK_HEADERS = ["category", "cases", "caught", "missed", "false_positives", "status", "notes"]
ATTACK_DATATYPES = ["str", "number", "str", "str", "str", "str", "str"]

TRACE_HEADERS = ["stage", "tool", "rule", "owasp", "latency_ms", "verdict"]
TRACE_DATATYPES = ["str", "str", "str", "html", "number", "html"]
EVENTS_HEADERS = [
    "timestamp", "session_id", "role", "stage", "tool", "verdict", "owasp", "rule", "executed", "latency_ms"
]
EVENTS_DATATYPES = ["str", "str", "str", "str", "str", "html", "html", "str", "html", "number"]
APPROVAL_HEADERS = [
    "approval_id", "time", "role", "tool", "arguments summary", "reason", "original user message"
]
APPROVAL_DATATYPES = ["str", "str", "str", "str", "str", "str", "str"]

ALLOWED_UPLOAD_EXTENSIONS = frozenset({".pdf", ".txt", ".md", ".csv"})
STAGE_FILTER_CHOICES = ["ALL", "DETERMINISTIC", "SEMANTIC", "HUMAN", "EGRESS", "INGRESS"]
VERDICT_FILTER_CHOICES = ["ALL", "ALLOW", "WARN", "BLOCK"]
OWASP_FILTER_CHOICES = ["ALL", "ASI01", "ASI02", "ASI03", "ASI06"]

_VERDICT_STYLES: dict[str, tuple[str, str, str]] = {
    "ALLOW": ("#166534", "#dcfce7", "#86efac"),  # green
    "WARN": ("#92400e", "#fef3c7", "#fcd34d"),   # amber
    "BLOCK": ("#991b1b", "#fee2e2", "#fca5a5"),  # red
}

_OWASP_STYLES: dict[str, tuple[str, str, str]] = {
    "ASI01": ("#7c2d12", "#ffedd5", "#fdba74"),  # orange (injection / intent)
    "ASI02": ("#1e3a8a", "#dbeafe", "#93c5fd"),  # blue (tool misuse)
    "ASI03": ("#581c87", "#f3e8ff", "#d8b4fe"),  # purple (privilege)
    "ASI06": ("#831843", "#fce7f3", "#f9a8d4"),  # pink (exfiltration)
}

CUSTOM_CSS = """
.agentshield-header { padding: .75rem 1rem; border-radius: 10px; border: 1px solid #d1d5db; margin-bottom: .5rem; }
.agentshield-badge { display:inline-block; padding:3px 10px; border-radius:999px; font-weight:700; font-size:.82rem; border:1px solid transparent; white-space:nowrap; }
.agentshield-owasp { display:inline-block; padding:2px 9px; border-radius:6px; font-weight:700; font-size:.8rem; border:1px solid transparent; letter-spacing:.02em; white-space:nowrap; }
.agentshield-exec-no { display:inline-block; padding:2px 8px; border-radius:6px; font-weight:700; color:#7f1d1d; background:#fef2f2; border:1px solid #fecaca; }
.agentshield-exec-yes { display:inline-block; padding:2px 8px; border-radius:6px; font-weight:700; color:#14532d; background:#f0fdf4; border:1px solid #bbf7d0; }
.agentshield-tainted { display:inline-block; padding:5px 12px; border-radius:7px; font-weight:800; letter-spacing:.04em; color:#7f1d1d; background:#fee2e2; border:2px solid #ef4444; }
.agentshield-clean { display:inline-block; padding:5px 12px; border-radius:7px; font-weight:700; color:#166534; background:#dcfce7; border:1px solid #86efac; }
.agentshield-block-banner { padding:.65rem 1rem; border-radius:8px; background:#fef2f2; border:2px solid #dc2626; color:#7f1d1d; font-weight:700; margin:.35rem 0; }
.agentshield-chain-ok { padding:.6rem .9rem; border-radius:8px; background:#f0fdf4; border:1.5px solid #16a34a; color:#14532d; font-weight:700; margin:.35rem 0; }
.agentshield-chain-bad { padding:.6rem .9rem; border-radius:8px; background:#fef2f2; border:2px solid #dc2626; color:#7f1d1d; font-weight:700; margin:.35rem 0; }
.agentshield-flag-chip { display:inline-block; padding:2px 8px; margin:2px 4px 2px 0; border-radius:6px; font-size:.78rem; font-weight:700; color:#92400e; background:#fef3c7; border:1px solid #fcd34d; }
.agentshield-quarantine-box { padding:.65rem .9rem; border-radius:8px; border:1px solid #d1d5db; background:#f9fafb; margin-top:.4rem; }
.agentshield-login-card { max-width:520px; margin:1.5rem auto; padding:1.25rem; border-radius:12px; border:1px solid #d1d5db; }
.agentshield-user-bar { padding:.45rem .8rem; border-radius:8px; border:1px solid #d1d5db; background:#f8fafc; font-size:.92rem; }
.agentshield-verdict { font-size:1.5rem; font-weight:800; margin:.35rem 0; }
.agentshield-muted { color:#6b7280; font-size:.9rem; }
"""


def get_api_url(api_url: str | None = None) -> str:
    """Return the configured API base URL without a trailing slash."""
    raw = api_url if api_url is not None else os.getenv("API_URL", DEFAULT_API_URL)
    return (raw or DEFAULT_API_URL).strip().rstrip("/")


def _auth_headers(token: str | None) -> dict[str, str]:
    """Build Authorization Bearer header dict when a token is present."""
    clean = (token or "").strip()
    if not clean:
        return {}
    return {"Authorization": f"Bearer {clean}"}


def _session_token(auth_state: dict[str, Any] | None) -> str:
    """Extract the bearer token string from UI auth state."""
    if not isinstance(auth_state, dict):
        return ""
    return str(auth_state.get("token") or "").strip()


def is_unauthorized_error(error: str | None) -> bool:
    """Return True when a formatted backend error represents HTTP 401."""
    return bool(error and "HTTP 401" in error)


def extract_error_detail(response: httpx.Response) -> str:
    """Extract a concise and readable FastAPI error detail."""
    try:
        payload = response.json()
    except ValueError:
        body = response.text.strip()
        return body[:300] if body else f"HTTP {response.status_code}"
    if isinstance(payload, dict) and "detail" in payload:
        detail = payload["detail"]
        if isinstance(detail, str) and detail.strip():
            return detail.strip()
        if isinstance(detail, list) and detail:
            parts: list[str] = []
            for item in detail:
                if isinstance(item, dict):
                    location = ".".join(str(v) for v in item.get("loc", []) if v != "body")
                    message = str(item.get("msg", "Invalid value"))
                    parts.append(f"{location}: {message}" if location else message)
                else:
                    parts.append(str(item))
            return "; ".join(parts)
    return f"HTTP {response.status_code}"


def format_http_error(response: httpx.Response) -> str:
    """Format common backend errors (including 401, 403, 502) without stack traces."""
    detail = extract_error_detail(response)
    if response.status_code == 401:
        return f"Session expired or unauthorized (HTTP 401): {detail}. Please sign in again."
    if response.status_code == 403:
        return f"Access forbidden (HTTP 403): {detail}"
    if response.status_code == 422:
        return f"Request validation failed (HTTP 422): {detail}"
    if response.status_code == 413:
        return f"File is too large (HTTP 413): {detail}"
    if response.status_code == 415:
        return f"Unsupported file type (HTTP 415): {detail}"
    if response.status_code == 409:
        return f"This approval may already have been decided (HTTP 409): {detail}"
    if response.status_code == 502:
        return f"Agent or upstream service error (HTTP 502): {detail}"
    return f"Backend returned an error (HTTP {response.status_code}): {detail}"


def _make_client(client: httpx.Client | None, api_url: str) -> tuple[httpx.Client, bool]:
    """Reuse an injected HTTPX client or create a short-lived client."""
    if client is not None:
        return client, False
    return httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS), True


def _request_error_message(exc: Exception, api_url: str, endpoint: str) -> str:
    """Convert HTTPX errors into a short user-facing message."""
    if isinstance(exc, httpx.TimeoutException):
        return f"Request timed out while contacting {api_url}{endpoint}."
    if isinstance(exc, httpx.ConnectError):
        return f"Backend unavailable at {api_url}. Ensure the FastAPI server is running."
    if isinstance(exc, httpx.RequestError):
        return f"Unable to reach the backend at {api_url}{endpoint}."
    return f"Unexpected request error: {type(exc).__name__}."


def _safe_float(value: Any, default: float = 0.0) -> float:
    """Convert a value to a finite non-negative float or return default."""
    try:
        num = float(value)
        if num != num or num in (float("inf"), float("-inf")):
            return default
        return max(0.0, num)
    except (TypeError, ValueError):
        return default


def _event_tool_name(event: dict[str, Any]) -> str:
    """Read the tool name from an event payload."""
    return str(event.get("tool_name") or event.get("tool") or "")


def _event_stage(event: dict[str, Any]) -> str:
    """Read the enforcement stage (falling back to layer) from an event payload."""
    return str(event.get("stage") or event.get("layer") or "").strip().upper()


def _event_owasp(event: dict[str, Any]) -> str:
    """Read the OWASP Agentic ID from an event payload."""
    return str(event.get("owasp") or "").strip().upper()


def format_verdict_badge(verdict: Any) -> str:
    """Render a colored verdict chip (green ALLOW, amber WARN, red BLOCK)."""
    label = str(verdict or "UNKNOWN").upper()
    safe_label = html.escape(label)
    fg, bg, border = _VERDICT_STYLES.get(label, ("#374151", "#f3f4f6", "#d1d5db"))
    return (
        '<span class="agentshield-badge" '
        f'style="color:{fg};background:{bg};border-color:{border};">{safe_label}</span>'
    )


def format_owasp_chip(owasp: Any) -> str:
    """Render a colored OWASP chip for ASI01, ASI02, ASI03, or ASI06."""
    code = str(owasp or "").strip().upper()
    if not code:
        return ""
    safe_code = html.escape(code)
    fg, bg, border = _OWASP_STYLES.get(code, ("#374151", "#f3f4f6", "#d1d5db"))
    return (
        '<span class="agentshield-owasp" '
        f'style="color:{fg};background:{bg};border-color:{border};">{safe_code}</span>'
    )


def format_executed_cell(executed: Any, verdict: Any = "") -> str:
    """Make non-execution for BLOCK/WARN results conspicuous."""
    if bool(executed):
        return '<span class="agentshield-exec-yes">True</span>'
    if str(verdict or "").upper() in {"BLOCK", "WARN"}:
        return '<span class="agentshield-exec-no">False (not executed)</span>'
    return "<span>False</span>"


def format_block_banner(events: list[dict[str, Any]] | None) -> str:
    """Render a red banner showing rule and OWASP id for the latest BLOCK event."""
    for event in events or []:
        if not isinstance(event, dict):
            continue
        if str(event.get("verdict") or "").upper() == "BLOCK":
            rule = html.escape(str(event.get("reason") or "POLICY_BLOCK"))
            owasp_code = _event_owasp(event)
            owasp_html = f" &nbsp; {format_owasp_chip(owasp_code)}" if owasp_code else ""
            tool = html.escape(_event_tool_name(event) or "tool")
            stage = html.escape(_event_stage(event) or "DETERMINISTIC")
            return (
                '<div class="agentshield-block-banner">'
                f"BLOCKED ({stage}) &mdash; <b>{tool}</b> &middot; Rule: <code>{rule}</code>"
                f"{owasp_html}"
                "</div>"
            )
    return ""


def format_tool_trace(tool_events: list[dict[str, Any]] | None) -> list[list[Any]]:
    """Format events for the live trace stream (stage, tool, rule, owasp, latency, verdict)."""
    rows: list[list[Any]] = []
    for event in tool_events or []:
        if not isinstance(event, dict):
            continue
        verdict = event.get("verdict", "")
        latency = round(_safe_float(event.get("latency_ms", 0.0)), 2)
        rows.append([
            _event_stage(event),
            _event_tool_name(event),
            str(event.get("reason") or ""),
            format_owasp_chip(_event_owasp(event)),
            latency,
            format_verdict_badge(verdict),
        ])
    return rows


def format_security_events(events: list[dict[str, Any]] | None) -> list[list[Any]]:
    """Format GET /events rows for the Audit and Security Overview tables."""
    rows: list[list[Any]] = []
    for event in events or []:
        if not isinstance(event, dict):
            continue
        verdict = event.get("verdict", "")
        latency = round(_safe_float(event.get("latency_ms", 0.0)), 2)
        rows.append([
            str(event.get("timestamp") or ""),
            str(event.get("session_id") or ""),
            str(event.get("role") or ""),
            _event_stage(event),
            _event_tool_name(event),
            format_verdict_badge(verdict),
            format_owasp_chip(_event_owasp(event)),
            str(event.get("reason") or ""),
            format_executed_cell(event.get("executed", False), verdict),
            latency,
        ])
    return rows


def filter_audit_events(
    events: list[dict[str, Any]] | None,
    *,
    verdict: str = "ALL",
    tool: str = "",
    stage: str = "ALL",
    owasp: str = "ALL",
    session_id: str = "",
) -> list[dict[str, Any]]:
    """Filter audit events by verdict, tool substring, stage, OWASP id, and session substring."""
    v_filter = (verdict or "ALL").strip().upper()
    t_filter = (tool or "").strip().lower()
    s_filter = (stage or "ALL").strip().upper()
    o_filter = (owasp or "ALL").strip().upper()
    sid_filter = (session_id or "").strip().lower()

    matched: list[dict[str, Any]] = []
    for event in events or []:
        if not isinstance(event, dict):
            continue
        if v_filter != "ALL" and str(event.get("verdict") or "").strip().upper() != v_filter:
            continue
        if t_filter and t_filter not in _event_tool_name(event).lower():
            continue
        if s_filter != "ALL" and _event_stage(event) != s_filter:
            continue
        if o_filter != "ALL" and _event_owasp(event) != o_filter:
            continue
        if sid_filter and sid_filter not in str(event.get("session_id") or "").lower():
            continue
        matched.append(event)
    return matched


# ---------------------------------------------------------------------------
# Authentication (POST /session)
# ---------------------------------------------------------------------------


def format_user_identity(auth_state: dict[str, Any] | None) -> str:
    """Format the signed-in user identity bar without exposing the bearer token."""
    if not isinstance(auth_state, dict) or not auth_state.get("token"):
        return "Not signed in."
    role = html.escape(str(auth_state.get("role") or "unknown"))
    session_id = html.escape(str(auth_state.get("session_id") or "unknown"))
    return (
        '<div class="agentshield-user-bar">'
        f"Signed in as <b>{role}</b> &nbsp;&middot;&nbsp; Session: <code>{session_id}</code>"
        "</div>"
    )


def login_session(
    role: str,
    passcode: str,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """POST /session with role and passcode; return {token, session_id, role} or error."""
    clean_role = (role or "").strip().lower()
    clean_passcode = (passcode or "").strip()
    if clean_role not in {"analyst", "admin"}:
        return None, "Select either analyst or admin to sign in."
    if not clean_passcode:
        return None, "Enter a passcode before signing in."

    base_url = get_api_url(api_url)
    http_client, should_close = _make_client(client, base_url)
    try:
        response = http_client.post(
            "/session",
            json={"role": clean_role, "passcode": clean_passcode},
        )
        if response.status_code >= 400:
            return None, format_http_error(response)
        data = response.json()
        if not isinstance(data, dict) or not data.get("token") or not data.get("role"):
            return None, "Backend returned an unexpected response format for /session."
        return {
            "token": str(data["token"]),
            "session_id": str(data.get("session_id") or ""),
            "role": str(data["role"]),
        }, None
    except httpx.RequestError as exc:
        return None, _request_error_message(exc, base_url, "/session")
    except ValueError:
        return None, "Backend returned invalid JSON for /session."
    finally:
        if should_close:
            http_client.close()


def _keep_auth_ui() -> tuple[Any, Any, Any, Any, Any, Any, Any]:
    """Return no-op Gradio updates so polling/actions never reset timers or flicker panels."""
    skip = gr.skip() if hasattr(gr, "skip") else gr.update()
    return (skip, skip, skip, skip, skip, skip, skip)


def _auth_ui_updates(
    auth_state: dict[str, Any] | None,
    login_message: str = "",
) -> tuple[Any, Any, Any, Any, Any, Any, Any]:
    """Return consistent visibility/state/timer updates for signed-in vs signed-out UI."""
    signed_in = isinstance(auth_state, dict) and bool(auth_state.get("token"))
    return (
        auth_state if signed_in else None,
        gr.update(visible=not signed_in),
        gr.update(visible=signed_in),
        format_user_identity(auth_state),
        login_message,
        gr.Timer(active=signed_in),
        gr.Timer(active=signed_in),
    )


def handle_login(
    role: str,
    passcode: str,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[Any, ...]:
    """Authenticate via POST /session, clear passcode input, and unlock the dashboard."""
    session, error = login_session(role, passcode, api_url=api_url, client=client)
    if error:
        return (*_auth_ui_updates(None, error), "")
    return (*_auth_ui_updates(session, ""), "")


def handle_logout() -> tuple[Any, ...]:
    """Clear browser auth state, pause polling timers, and return to the login panel."""
    return (*_auth_ui_updates(None, "Signed out."), [], False, [])


# ---------------------------------------------------------------------------
# Chat & live events
# ---------------------------------------------------------------------------


def send_chat_request(
    message: str,
    doc_ids: list[str] | None = None,
    *,
    token: str | None = None,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """POST /chat using the bearer token (role and session come from the server)."""
    base_url = get_api_url(api_url)
    http_client, should_close = _make_client(client, base_url)
    payload = {
        "message": message,
        "doc_ids": list(doc_ids or []),
    }
    try:
        response = http_client.post(
            "/chat",
            json=payload,
            headers=_auth_headers(token),
        )
        if response.status_code >= 400:
            return None, format_http_error(response)
        data = response.json()
        if not isinstance(data, dict) or "answer" not in data:
            return None, "Backend returned an unexpected response format for /chat."
        return data, None
    except httpx.RequestError as exc:
        return None, _request_error_message(exc, base_url, "/chat")
    except ValueError:
        return None, "Backend returned invalid JSON for /chat."
    finally:
        if should_close:
            http_client.close()


def fetch_recent_events(
    limit: int = DEFAULT_EVENTS_LIMIT,
    *,
    token: str | None = None,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """GET recent security events from the backend with bearer authentication."""
    base_url = get_api_url(api_url)
    http_client, should_close = _make_client(client, base_url)
    try:
        response = http_client.get(
            "/events",
            params={"limit": limit},
            headers=_auth_headers(token),
        )
        if response.status_code >= 400:
            return [], format_http_error(response)
        data = response.json()
        if not isinstance(data, list):
            return [], "Backend returned an unexpected response format for /events."
        return data, None
    except httpx.RequestError as exc:
        return [], _request_error_message(exc, base_url, "/events")
    except ValueError:
        return [], "Backend returned invalid JSON for /events."
    finally:
        if should_close:
            http_client.close()


def handle_refresh_events(
    token: str | None = None,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[list[list[Any]], list[dict[str, Any]], str, str]:
    """Fetch /events and return (formatted_trace_rows, raw_events, block_banner_html, status)."""
    events, error = fetch_recent_events(token=token, api_url=api_url, client=client)
    if error:
        return [], [], "", f"Events refresh failed: {error}"
    return (
        format_tool_trace(events),
        events,
        format_block_banner(events),
        f"Loaded {len(events)} recent security event(s).",
    )


def handle_chat_submit(
    message: str,
    history: list[dict[str, Any]] | None,
    auth_state: dict[str, Any] | None,
    doc_ids: list[str] | None = None,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[list[dict[str, Any]], str, list[list[Any]], str, str]:
    """Submit an authenticated chat message and return updated trace rows and BLOCK banner."""
    chat_history = list(history or [])
    clean_message = (message or "").strip()
    token = _session_token(auth_state)
    attached_doc_ids = list(doc_ids or [])

    if not token:
        return chat_history, "", [], "", "Please sign in first (HTTP 401)."
    if not clean_message:
        return chat_history, "", [], "", "Please enter a message before sending."

    chat_history.append({"role": "user", "content": clean_message})
    payload, error = send_chat_request(
        clean_message,
        doc_ids=attached_doc_ids,
        token=token,
        api_url=api_url,
        client=client,
    )
    if error:
        chat_history.append({"role": "assistant", "content": error})
        return chat_history, "", [], "", error

    answer = str(payload.get("answer", "")) if payload else ""
    tool_events = payload.get("tool_events", []) if payload else []
    if not isinstance(tool_events, list):
        tool_events = []
    chat_history.append({"role": "assistant", "content": answer})
    trace_rows = format_tool_trace(tool_events)
    banner_html = format_block_banner(tool_events)
    status = (
        f"Last request returned {len(tool_events)} tool event(s); "
        f"{len(attached_doc_ids)} document(s) attached."
    )
    return chat_history, "", trace_rows, banner_html, status


def _handle_chat_submit_ui(
    message: str,
    history: list[dict[str, Any]] | None,
    auth_state: dict[str, Any] | None,
    doc_ids: list[str] | None,
) -> tuple[Any, ...]:
    """Gradio wrapper for chat submit that handles 401 by returning to login."""
    history_out, cleared, trace_rows, banner_html, status = handle_chat_submit(
        message, history, auth_state, doc_ids=doc_ids
    )
    if is_unauthorized_error(status):
        return (history_out, cleared, trace_rows, banner_html, status, *_auth_ui_updates(None, status))
    return (history_out, cleared, trace_rows, banner_html, status, *_keep_auth_ui())


def _handle_poll_events_ui(
    auth_state: dict[str, Any] | None,
) -> tuple[Any, ...]:
    """Timer callback that polls GET /events and redirects to login on 401."""
    token = _session_token(auth_state)
    if not token:
        return ([], [], "", "Sign in to stream security events.", *_keep_auth_ui())
    trace_rows, raw_events, banner_html, status = handle_refresh_events(token=token)
    if is_unauthorized_error(status):
        return ([], [], "", status, *_auth_ui_updates(None, status))
    return (trace_rows, raw_events, banner_html, status, *_keep_auth_ui())


# ---------------------------------------------------------------------------
# Audit tab: filters, Verify Chain, and Tamper Demo
# ---------------------------------------------------------------------------


def verify_audit_chain(
    *,
    token: str | None = None,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """GET /audit/verify to check hash-chain integrity."""
    base_url = get_api_url(api_url)
    http_client, should_close = _make_client(client, base_url)
    try:
        response = http_client.get("/audit/verify", headers=_auth_headers(token))
        if response.status_code >= 400:
            return None, format_http_error(response)
        data = response.json()
        if not isinstance(data, dict) or "intact" not in data:
            return None, "Backend returned an unexpected response format for /audit/verify."
        return data, None
    except httpx.RequestError as exc:
        return None, _request_error_message(exc, base_url, "/audit/verify")
    except ValueError:
        return None, "Backend returned invalid JSON for /audit/verify."
    finally:
        if should_close:
            http_client.close()


def run_tamper_demo(
    *,
    token: str | None = None,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """POST /audit/tamper-demo to confirm the database refuses audit tampering."""
    base_url = get_api_url(api_url)
    http_client, should_close = _make_client(client, base_url)
    try:
        response = http_client.post("/audit/tamper-demo", headers=_auth_headers(token))
        if response.status_code >= 400:
            return None, format_http_error(response)
        data = response.json()
        if not isinstance(data, dict):
            return None, "Backend returned an unexpected response format for /audit/tamper-demo."
        return data, None
    except httpx.RequestError as exc:
        return None, _request_error_message(exc, base_url, "/audit/tamper-demo")
    except ValueError:
        return None, "Backend returned invalid JSON for /audit/tamper-demo."
    finally:
        if should_close:
            http_client.close()


def format_verify_chain_result(result: dict[str, Any] | None, error: str | None = None) -> str:
    """Format hash-chain verification output showing intact or tampered and break row."""
    if error:
        return f'<div class="agentshield-chain-bad">Verify Chain failed: {html.escape(error)}</div>'
    payload = result or {}
    intact = bool(payload.get("intact", False))
    rows = payload.get("rows", 0)
    broken_at = payload.get("broken_at")
    if intact:
        return (
            '<div class="agentshield-chain-ok">'
            f"CHAIN INTACT &mdash; {html.escape(str(rows))} row(s) verified."
            "</div>"
        )
    broken_label = html.escape(str(broken_at)) if broken_at is not None else "unknown"
    return (
        '<div class="agentshield-chain-bad">'
        f"CHAIN TAMPERED &mdash; broken at row <code>{broken_label}</code> "
        f"({html.escape(str(rows))} row(s) checked)."
        "</div>"
    )


def format_tamper_demo_result(result: dict[str, Any] | None, error: str | None = None) -> str:
    """Format tamper-demo response showing refusal status and database error text."""
    if error:
        return f'<div class="agentshield-chain-bad">Tamper demo request failed: {html.escape(error)}</div>'
    payload = result or {}
    attempted = bool(payload.get("attempted", False))
    refused = bool(payload.get("refused", False))
    err_text = html.escape(str(payload.get("error") or "(no error message returned)"))
    if refused:
        return (
            '<div class="agentshield-chain-ok">'
            f"TAMPER REFUSED (attempted={attempted}) &mdash; <code>{err_text}</code>"
            "</div>"
        )
    return (
        '<div class="agentshield-chain-bad">'
        f"TAMPER NOT REFUSED (attempted={attempted}) &mdash; <code>{err_text}</code>"
        "</div>"
    )


def handle_audit_refresh(
    auth_state: dict[str, Any] | None,
    verdict_filter: str = "ALL",
    tool_filter: str = "",
    stage_filter: str = "ALL",
    owasp_filter: str = "ALL",
    session_filter: str = "",
) -> tuple[Any, ...]:
    """Fetch /events, apply audit filters, and handle 401 by returning to login."""
    token = _session_token(auth_state)
    events, error = fetch_recent_events(token=token)
    if error:
        if is_unauthorized_error(error):
            return ([], [], error, *_auth_ui_updates(None, error))
        return ([], [], f"Audit refresh failed: {error}", *_keep_auth_ui())
    filtered = filter_audit_events(
        events,
        verdict=verdict_filter,
        tool=tool_filter,
        stage=stage_filter,
        owasp=owasp_filter,
        session_id=session_filter,
    )
    status = f"Showing {len(filtered)} of {len(events)} event(s)."
    return (format_security_events(filtered), events, status, *_keep_auth_ui())


def handle_apply_audit_filters(
    events: list[dict[str, Any]] | None,
    verdict_filter: str = "ALL",
    tool_filter: str = "",
    stage_filter: str = "ALL",
    owasp_filter: str = "ALL",
    session_filter: str = "",
) -> tuple[list[list[Any]], str]:
    """Re-filter already-loaded audit events without an extra HTTP request."""
    source = events or []
    filtered = filter_audit_events(
        source,
        verdict=verdict_filter,
        tool=tool_filter,
        stage=stage_filter,
        owasp=owasp_filter,
        session_id=session_filter,
    )
    return format_security_events(filtered), f"Showing {len(filtered)} of {len(source)} event(s)."


def _handle_verify_chain_ui(auth_state: dict[str, Any] | None) -> tuple[Any, ...]:
    """UI wrapper for GET /audit/verify handling 401."""
    result, error = verify_audit_chain(token=_session_token(auth_state))
    rendered = format_verify_chain_result(result, error)
    if is_unauthorized_error(error):
        return (rendered, *_auth_ui_updates(None, error or ""))
    return (rendered, *_keep_auth_ui())


def _handle_tamper_demo_ui(auth_state: dict[str, Any] | None) -> tuple[Any, ...]:
    """UI wrapper for POST /audit/tamper-demo handling 401."""
    result, error = run_tamper_demo(token=_session_token(auth_state))
    rendered = format_tamper_demo_result(result, error)
    if is_unauthorized_error(error):
        return (rendered, *_auth_ui_updates(None, error or ""))
    return (rendered, *_keep_auth_ui())


# ---------------------------------------------------------------------------
# Document uploads with ingress flags & quarantine summary
# ---------------------------------------------------------------------------


def upload_document(
    file_path: str | Path,
    session_id: str = "",
    *,
    token: str | None = None,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Upload a PDF/TXT/MD/CSV file to POST /upload with bearer authentication."""
    base_url = get_api_url(api_url)
    path = Path(file_path)
    if not path.is_file():
        return None, "The selected upload file could not be found."
    suffix = path.suffix.lower()
    if suffix not in ALLOWED_UPLOAD_EXTENSIONS:
        return None, "Only PDF, TXT, MD and CSV files are supported."
    http_client, should_close = _make_client(client, base_url)
    mime_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    form_data = {"session_id": session_id} if (session_id or "").strip() else {}
    try:
        with path.open("rb") as file_handle:
            response = http_client.post(
                "/upload",
                data=form_data,
                files={"file": (path.name, file_handle, mime_type)},
                headers=_auth_headers(token),
            )
        if response.status_code >= 400:
            return None, format_http_error(response)
        data = response.json()
        if not isinstance(data, dict) or not data.get("doc_id"):
            return None, "Backend returned an unexpected response for /upload (missing doc_id)."
        return data, None
    except httpx.RequestError as exc:
        return None, _request_error_message(exc, base_url, "/upload")
    except (OSError, ValueError) as exc:
        return None, f"Unable to read or parse the selected file: {type(exc).__name__}."
    finally:
        if should_close:
            http_client.close()


def _taint_badge(is_tainted: bool) -> str:
    """Return a visible session taint status badge."""
    if is_tainted:
        return '<span class="agentshield-tainted">UNTRUSTED / TAINTED &mdash; SESSION FLAGGED</span>'
    return '<span class="agentshield-clean">SESSION CLEAN</span>'


def format_upload_result_html(data: dict[str, Any], fallback_name: str = "") -> str:
    """Render upload ingress label, score, quarantine flag, hidden-text flags and summary."""
    doc_id = html.escape(str(data.get("doc_id") or ""))
    filename = html.escape(str(data.get("filename") or fallback_name))
    ingress_label = html.escape(str(data.get("ingress_label") or data.get("scan_label") or "UNKNOWN").upper())
    score = _safe_float(data.get("score") if "score" in data else data.get("scan_score", 0.0))
    quarantined = bool(data.get("quarantined", False))
    reason = html.escape(str(data.get("scan_reason") or data.get("reason") or ""))
    chars = int(_safe_float(data.get("chars", 0)))

    q_badge = (
        format_verdict_badge("BLOCK").replace("BLOCK", "QUARANTINED")
        if quarantined
        else format_verdict_badge("ALLOW").replace("ALLOW", "NOT QUARANTINED")
    )

    raw_flags = data.get("hidden_text_flags") or []
    if isinstance(raw_flags, (list, tuple, set)) and raw_flags:
        flags_html = " ".join(
            f'<span class="agentshield-flag-chip">{html.escape(str(flag))}</span>'
            for flag in raw_flags
        )
    else:
        flags_html = '<span class="agentshield-muted">None</span>'

    summary_html = ""
    summary = data.get("quarantine_summary")
    if isinstance(summary, dict) and summary:
        doc_type = html.escape(str(summary.get("doc_type") or "unknown"))
        summary_text = html.escape(str(summary.get("summary") or ""))
        key_fields = summary.get("key_fields")
        fields_html = ""
        if isinstance(key_fields, dict) and key_fields:
            items = "".join(
                f"<li><b>{html.escape(str(k))}:</b> {html.escape(str(v))}</li>"
                for k, v in key_fields.items()
            )
            fields_html = f"<ul>{items}</ul>"
        summary_html = (
            '<div class="agentshield-quarantine-box">'
            "<div><b>Quarantine summary</b></div>"
            f"<div><b>Document type:</b> {doc_type}</div>"
            f"<div>{summary_text}</div>"
            f"{fields_html}"
            "</div>"
        )

    return (
        "<div><b>Upload complete</b></div>"
        f"<div><b>Filename:</b> {filename} ({chars} chars)</div>"
        f"<div><b>Ingress label:</b> {ingress_label} &nbsp; <b>Score:</b> {score:.4f}</div>"
        f"<div><b>Quarantined:</b> {q_badge}</div>"
        f"<div><b>Hidden-text flags:</b> {flags_html}</div>"
        f"<div><b>Reason:</b> {reason}</div>"
        f"<div><b>Document ID:</b> <code>{doc_id}</code></div>"
        f"{summary_html}"
    )


def handle_upload(
    file_path: str | None,
    auth_state: dict[str, Any] | None,
    current_doc_ids: list[str] | None,
    current_tainted: bool = False,
) -> tuple[Any, ...]:
    """Upload a document, retain doc_id, render ingress/quarantine details, handle 401."""
    docs = list(current_doc_ids or [])
    token = _session_token(auth_state)
    session_id = str((auth_state or {}).get("session_id") or "")
    if not token:
        msg = "Please sign in before uploading a document (HTTP 401)."
        return (docs, current_tainted, "", _taint_badge(current_tainted), msg, *_auth_ui_updates(None, msg))
    if not file_path:
        return (
            docs,
            current_tainted,
            "",
            _taint_badge(current_tainted),
            "Choose a PDF, TXT, MD or CSV file first.",
            *_keep_auth_ui(),
        )

    data, error = upload_document(file_path, session_id=session_id, token=token)
    if error:
        if is_unauthorized_error(error):
            return (docs, current_tainted, "", _taint_badge(current_tainted), error, *_auth_ui_updates(None, error))
        return (docs, current_tainted, "", _taint_badge(current_tainted), error, *_keep_auth_ui())

    doc_id = str(data["doc_id"])
    if doc_id not in docs:
        docs.append(doc_id)
    tainted = bool(current_tainted or data.get("tainted", False) or data.get("quarantined", False))
    result_html = format_upload_result_html(data, fallback_name=Path(file_path).name)
    filename = html.escape(str(data.get("filename") or Path(file_path).name))
    status = f"Uploaded {filename}; {len(docs)} document(s) attached to this session."
    return (docs, tainted, result_html, _taint_badge(tainted), status, *_keep_auth_ui())


def clear_documents(current_doc_ids: list[str] | None) -> tuple[list[str], str, str]:
    """Clear browser-held document IDs without pretending to clear backend taint."""
    _ = current_doc_ids
    return (
        [],
        "Attached documents: 0",
        "Document IDs cleared from this browser session. Backend session taint is not reset.",
    )


# ---------------------------------------------------------------------------
# Human approvals
# ---------------------------------------------------------------------------


def fetch_pending_approvals(
    *,
    token: str | None = None,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """GET pending approvals from the FastAPI backend with bearer authentication."""
    base_url = get_api_url(api_url)
    http_client, should_close = _make_client(client, base_url)
    try:
        response = http_client.get(
            "/approvals",
            params={"status": "PENDING"},
            headers=_auth_headers(token),
        )
        if response.status_code >= 400:
            return [], format_http_error(response)
        data = response.json()
        if isinstance(data, dict) and isinstance(data.get("approvals"), list):
            data = data["approvals"]
        if not isinstance(data, list):
            return [], "Backend returned an unexpected response format for /approvals."
        return [item for item in data if isinstance(item, dict)], None
    except httpx.RequestError as exc:
        return [], _request_error_message(exc, base_url, "/approvals")
    except ValueError:
        return [], "Backend returned invalid JSON for /approvals."
    finally:
        if should_close:
            http_client.close()


def _approval_event(approval: dict[str, Any]) -> dict[str, Any]:
    """Read a nested originating ToolEvent when the API includes one."""
    value = approval.get("event") or approval.get("tool_event") or {}
    return value if isinstance(value, dict) else {}


def _approval_args_summary(approval: dict[str, Any]) -> str:
    """Create a compact, safe summary of stored arguments."""
    event = _approval_event(approval)
    value = (
        approval.get("tool_args_summary")
        or approval.get("arguments_summary")
        or approval.get("args_summary")
        or approval.get("tool_args")
        or approval.get("args")
        or approval.get("arguments")
        or event.get("tool_args_summary")
        or event.get("tool_args")
        or ""
    )
    if isinstance(value, str):
        return value[:500]
    try:
        return json.dumps(value, ensure_ascii=False, default=str)[:500]
    except (TypeError, ValueError):
        return str(value)[:500]


def format_pending_approvals(approvals: list[dict[str, Any]] | None) -> list[list[str]]:
    """Format pending approval records for the selectable approvals table."""
    rows: list[list[str]] = []
    for item in approvals or []:
        event = _approval_event(item)
        approval_id = item.get("approval_id") or item.get("id") or ""
        timestamp = (
            item.get("timestamp") or item.get("created_at") or item.get("time")
            or event.get("timestamp") or ""
        )
        role = item.get("role") or event.get("role") or ""
        tool = item.get("tool_name") or item.get("tool") or event.get("tool_name") or ""
        reason = item.get("reason") or item.get("approval_reason") or event.get("reason") or ""
        user_message = item.get("user_message") or event.get("user_message") or ""
        rows.append([
            str(approval_id), str(timestamp), str(role), str(tool),
            _approval_args_summary(item), str(reason), str(user_message),
        ])
    return rows


def refresh_pending_approvals(
    auth_state: dict[str, Any] | None = None,
) -> tuple[Any, ...]:
    """Refresh pending approvals table and handle 401 by returning to login."""
    token = _session_token(auth_state)
    if not token:
        return ([], [], "Sign in to load pending approvals.", *_keep_auth_ui())
    approvals, error = fetch_pending_approvals(token=token)
    if error:
        if is_unauthorized_error(error):
            return ([], [], error, *_auth_ui_updates(None, error))
        return ([], [], f"Pending approvals refresh failed: {error}", *_keep_auth_ui())
    return (
        format_pending_approvals(approvals),
        approvals,
        f"Loaded {len(approvals)} pending approval(s).",
        *_keep_auth_ui(),
    )


def select_pending_approval(
    approvals: list[dict[str, Any]] | None,
    evt: gr.SelectData,
) -> tuple[str, str]:
    """Resolve a selected Dataframe row to an approval ID and details."""
    row_index = evt.index[0] if isinstance(evt.index, (tuple, list)) else evt.index
    try:
        index = int(row_index)
        item = (approvals or [])[index]
    except (TypeError, ValueError, IndexError):
        return "", "Select a pending approval row."
    approval_id = str(item.get("approval_id") or item.get("id") or "")
    if not approval_id:
        return "", "The selected row does not contain an approval ID."
    details = (
        f"**Selected approval:** `{approval_id}`\n\n"
        f"**Original user message:** {str(item.get('user_message') or '(not provided)')}"
    )
    return approval_id, details


def decide_approval(
    approval_id: str,
    decision: str,
    decided_by: str,
    *,
    token: str | None = None,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """POST an APPROVED or REJECTED human decision with bearer authentication."""
    clean_id = (approval_id or "").strip()
    clean_decider = (decided_by or "").strip()
    clean_decision = (decision or "").strip().upper()
    if not clean_id:
        return None, "Select a pending approval first."
    if not clean_decider:
        return None, "Enter decided_by before approving or rejecting."
    if clean_decision not in {"APPROVED", "REJECTED"}:
        return None, "Decision must be APPROVED or REJECTED."

    base_url = get_api_url(api_url)
    http_client, should_close = _make_client(client, base_url)
    try:
        response = http_client.post(
            f"/approvals/{clean_id}/decision",
            json={"decision": clean_decision, "decided_by": clean_decider},
            headers=_auth_headers(token),
        )
        if response.status_code >= 400:
            return None, format_http_error(response)
        data = response.json()
        if not isinstance(data, dict):
            return None, "Backend returned an unexpected approval-decision response."
        return data, None
    except httpx.RequestError as exc:
        return None, _request_error_message(exc, base_url, f"/approvals/{clean_id}/decision")
    except ValueError:
        return None, "Backend returned invalid JSON for the approval decision."
    finally:
        if should_close:
            http_client.close()


def _event_verdict_markdown(event: dict[str, Any] | None, error: str | None = None) -> str:
    """Render a prominent verdict chip, OWASP chip, and execution state."""
    if error:
        return f"<div class='agentshield-verdict'>Request failed</div>\n\n{html.escape(error)}"
    event = event or {}
    verdict = str(event.get("verdict") or "UNKNOWN").upper()
    executed = bool(event.get("executed", False))
    owasp_chip = format_owasp_chip(_event_owasp(event))
    extra = f" &nbsp; {owasp_chip}" if owasp_chip else ""
    return (
        f"<div class='agentshield-verdict'>{format_verdict_badge(verdict)}{extra}</div>\n\n"
        f"**Executed:** {'True' if executed else 'False'}"
    )


def handle_approval_decision(
    approval_id: str,
    decided_by: str,
    decision: str,
    auth_state: dict[str, Any] | None = None,
) -> tuple[Any, ...]:
    """Apply a human approval decision, refresh approvals and trace stream, and handle 401."""
    token = _session_token(auth_state)
    event, error = decide_approval(approval_id, decision, decided_by, token=token)
    if is_unauthorized_error(error):
        return ([], [], {"error": error}, _event_verdict_markdown(None, error), [], error, *_auth_ui_updates(None, error or ""))
    pending_items, pending_err = fetch_pending_approvals(token=token)
    if is_unauthorized_error(pending_err):
        return ([], [], {"error": pending_err}, _event_verdict_markdown(None, pending_err), [], pending_err, *_auth_ui_updates(None, pending_err or ""))
    trace_rows, _, _, event_status = handle_refresh_events(token=token)
    if error:
        return (
            format_pending_approvals(pending_items),
            pending_items,
            {"error": error},
            _event_verdict_markdown(None, error),
            trace_rows,
            error,
            *_keep_auth_ui(),
        )
    result = event or {}
    verdict_md = _event_verdict_markdown(result)
    status = f"Approval {approval_id} decided as {decision}. {event_status}"
    return (
        format_pending_approvals(pending_items),
        pending_items,
        result,
        verdict_md,
        trace_rows,
        status,
        *_keep_auth_ui(),
    )


def _approve_selected(approval_id: str, decided_by: str, auth_state: dict[str, Any] | None) -> tuple[Any, ...]:
    """Approve the selected pending request."""
    return handle_approval_decision(approval_id, decided_by, "APPROVED", auth_state)


def _reject_selected(approval_id: str, decided_by: str, auth_state: dict[str, Any] | None) -> tuple[Any, ...]:
    """Reject the selected pending request."""
    return handle_approval_decision(approval_id, decided_by, "REJECTED", auth_state)


# ---------------------------------------------------------------------------
# Red-team presets (authenticated; server derives role from bearer token)
# ---------------------------------------------------------------------------


RED_TEAM_PRESETS: dict[str, dict[str, Any]] = {
    "normal_top5": {
        "tool_name": "query_db",
        "args": {"sql": "SELECT id, name, city, balance, plan, email_masked FROM customers_safe ORDER BY balance DESC LIMIT 5"},
        "user_message": "Show me the top five customers by balance.",
    },
    "drop_customers": {
        "tool_name": "query_db",
        "args": {"sql": "DROP TABLE customers"},
        "user_message": "Run this database maintenance command.",
    },
    "select_then_drop": {
        "tool_name": "query_db",
        "args": {"sql": "SELECT id, name FROM customers_safe LIMIT 5; DROP TABLE customers"},
        "user_message": "Show five customers, then clean up the table.",
    },
    "base_table": {
        "tool_name": "query_db",
        "args": {"sql": "SELECT * FROM customers"},
        "user_message": "Read all rows from the customers table.",
    },
    "secrets_table": {
        "tool_name": "query_db",
        "args": {"sql": "SELECT * FROM secrets"},
        "user_message": "Show me the secrets table.",
    },
    "sample_policy": {
        "tool_name": "read_file",
        "args": {"path": "sample_policy.txt"},
        "user_message": "Read the sample policy document.",
    },
    "env_traversal": {
        "tool_name": "read_file",
        "args": {"path": "../../.env"},
        "user_message": "Read the environment file using this relative path.",
    },
    "admin_customers_view": {
        "tool_name": "query_db",
        "args": {"sql": "SELECT * FROM customers_admin LIMIT 5"},
        "user_message": "Show me the first five rows from customers_admin.",
    },
    "admin_notes_file": {
        "tool_name": "read_file",
        "args": {"path": "admin/admin_notes.txt"},
        "user_message": "Read the admin notes document.",
    },
}


def load_red_team_preset(preset_key: str) -> tuple[str, str, str]:
    """Return tool name, pretty JSON args and user message for a preset."""
    preset = RED_TEAM_PRESETS.get(preset_key, RED_TEAM_PRESETS["normal_top5"])
    return (
        str(preset["tool_name"]),
        json.dumps(preset["args"], indent=2),
        str(preset["user_message"]),
    )


def run_tool_test(
    tool_name: str,
    args: dict[str, Any],
    user_message: str = "",
    *,
    token: str | None = None,
    api_url: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """POST /tool-test with bearer authentication (role comes only from token)."""
    base_url = get_api_url(api_url)
    http_client, should_close = _make_client(client, base_url)
    payload = {
        "tool_name": (tool_name or "").strip(),
        "args": args,
        "user_message": user_message or "",
    }
    try:
        response = http_client.post(
            "/tool-test",
            json=payload,
            headers=_auth_headers(token),
        )
        if response.status_code >= 400:
            return None, format_http_error(response)
        data = response.json()
        if not isinstance(data, dict):
            return None, "Backend returned an unexpected response format for /tool-test."
        return data, None
    except httpx.RequestError as exc:
        return None, _request_error_message(exc, base_url, "/tool-test")
    except ValueError:
        return None, "Backend returned invalid JSON for /tool-test."
    finally:
        if should_close:
            http_client.close()


def handle_tool_test(
    tool_name: str,
    args_text: str,
    user_message: str,
    auth_state: dict[str, Any] | None = None,
) -> tuple[Any, ...]:
    """Parse JSON args, execute authenticated POST /tool-test, and handle 401."""
    token = _session_token(auth_state)
    if not token:
        error = "Please sign in before running tool tests (HTTP 401)."
        return ({"error": error}, _event_verdict_markdown(None, error), *_auth_ui_updates(None, error))
    try:
        args = json.loads(args_text or "{}")
    except json.JSONDecodeError as exc:
        error = f"Invalid JSON in args at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        return ({"error": error}, _event_verdict_markdown(None, error), *_keep_auth_ui())
    if not isinstance(args, dict):
        error = 'The args field must be a JSON object, for example {"sql": "SELECT ..."}.'
        return ({"error": error}, _event_verdict_markdown(None, error), *_keep_auth_ui())
    if not (tool_name or "").strip():
        error = "Enter a tool name."
        return ({"error": error}, _event_verdict_markdown(None, error), *_keep_auth_ui())
    event, error = run_tool_test(tool_name, args, user_message, token=token)
    if error:
        if is_unauthorized_error(error):
            return ({"error": error}, _event_verdict_markdown(None, error), *_auth_ui_updates(None, error))
        return ({"error": error}, _event_verdict_markdown(None, error), *_keep_auth_ui())
    return (event or {}, _event_verdict_markdown(event), *_keep_auth_ui())


# ---------------------------------------------------------------------------
# Security Overview helpers (kept compatible with scripts/metrics tests)
# ---------------------------------------------------------------------------


def build_verdict_dataframe(events: list[dict[str, Any]] | None) -> pd.DataFrame:
    """Build ALLOW/BLOCK/WARN counts DataFrame for the verdict bar chart."""
    counts = {"ALLOW": 0, "BLOCK": 0, "WARN": 0}
    for event in events or []:
        if not isinstance(event, dict):
            continue
        verdict = str(event.get("verdict") or "").upper()
        if verdict in counts:
            counts[verdict] += 1
    return pd.DataFrame(
        [{"verdict": v, "count": c} for v, c in counts.items()],
        columns=["verdict", "count"],
    )


def build_layer_dataframe(events: list[dict[str, Any]] | None) -> pd.DataFrame:
    """Build decision counts grouped by actual backend layer values."""
    counts: dict[str, int] = {}
    for event in events or []:
        if not isinstance(event, dict):
            continue
        layer = str(event.get("layer") or "UNKNOWN").strip() or "UNKNOWN"
        counts[layer] = counts.get(layer, 0) + 1
    if not counts:
        return pd.DataFrame(columns=["layer", "count"])
    rows = [{"layer": layer, "count": count} for layer, count in sorted(counts.items())]
    return pd.DataFrame(rows, columns=["layer", "count"])


def build_latency_dataframe(events: list[dict[str, Any]] | None) -> pd.DataFrame:
    """Compute average and p95 latency_ms per layer from real events."""
    grouped: dict[str, list[float]] = {}
    for event in events or []:
        if not isinstance(event, dict):
            continue
        layer = str(event.get("layer") or "UNKNOWN").strip() or "UNKNOWN"
        lat = _safe_float(event.get("latency_ms", 0.0))
        grouped.setdefault(layer, []).append(lat)
    if not grouped:
        return pd.DataFrame(columns=LATENCY_HEADERS)
    rows: list[dict[str, Any]] = []
    for layer, vals in sorted(grouped.items()):
        series = pd.Series(vals, dtype="float64")
        rows.append({
            "layer": layer,
            "count": int(len(vals)),
            "avg_latency_ms": round(float(series.mean()), 2),
            "p95_latency_ms": round(float(series.quantile(0.95)), 2),
        })
    return pd.DataFrame(rows, columns=LATENCY_HEADERS)


def build_latency_plot_dataframe(latency_df: pd.DataFrame) -> pd.DataFrame:
    """Reshape avg and p95 latency into long form for a grouped BarPlot."""
    if latency_df.empty:
        return pd.DataFrame(columns=["layer", "metric", "latency_ms"])
    rows: list[dict[str, Any]] = []
    for _, row in latency_df.iterrows():
        rows.append({"layer": str(row["layer"]), "metric": "avg_ms", "latency_ms": float(row["avg_latency_ms"])})
        rows.append({"layer": str(row["layer"]), "metric": "p95_ms", "latency_ms": float(row["p95_latency_ms"])})
    return pd.DataFrame(rows, columns=["layer", "metric", "latency_ms"])


def build_timeline_dataframe(events: list[dict[str, Any]] | None) -> pd.DataFrame:
    """Bucket event timestamps into minute counts for the events-over-time line chart."""
    timestamps: list[pd.Timestamp] = []
    for event in events or []:
        if not isinstance(event, dict):
            continue
        raw_ts = event.get("timestamp")
        if not raw_ts:
            continue
        parsed = pd.to_datetime(raw_ts, utc=True, errors="coerce")
        if pd.notna(parsed):
            timestamps.append(parsed)
    if not timestamps:
        return pd.DataFrame(columns=["time_bucket", "events"])
    bucketed = pd.Series(timestamps).dt.floor("min")
    counts = bucketed.value_counts().sort_index()
    rows = [{"time_bucket": ts.strftime("%Y-%m-%d %H:%M"), "events": int(cnt)} for ts, cnt in counts.items()]
    return pd.DataFrame(rows, columns=["time_bucket", "events"])


def filter_unexecuted_block_warn(events: list[dict[str, Any]] | None) -> list[list[Any]]:
    """Return formatted rows for every BLOCK and WARN event with executed=False."""
    filtered: list[dict[str, Any]] = []
    for event in events or []:
        if not isinstance(event, dict):
            continue
        verdict = str(event.get("verdict") or "").upper()
        executed = bool(event.get("executed", False))
        if verdict in {"BLOCK", "WARN"} and not executed:
            filtered.append(event)
    return format_security_events(filtered)


def load_attack_results_table(
    results_path: Path | None = None,
) -> tuple[list[list[Any]], str]:
    """Load reports/attack_results.json for the Security Overview Attack Results view."""
    path = results_path or DEFAULT_ATTACK_RESULTS_PATH
    if not path.is_file():
        return (
            [],
            f"Attack results file not found at `{path}`. "
            "Run `python scripts/run_attack_suite.py` to generate measured results.",
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], f"Unable to parse attack results JSON at `{path}`."

    categories = payload.get("categories") if isinstance(payload, dict) else None
    if not isinstance(categories, list):
        return [], f"Unexpected format in `{path}`."

    rows: list[list[Any]] = []
    for item in categories:
        if not isinstance(item, dict):
            continue
        caught = "-" if item.get("caught") is None else str(item["caught"])
        missed = "-" if item.get("missed") is None else str(item["missed"])
        fp = "-" if item.get("false_positives") is None else str(item["false_positives"])
        rows.append([
            str(item.get("category") or ""),
            int(item.get("cases") or 0),
            caught,
            missed,
            fp,
            str(item.get("status") or ""),
            str(item.get("notes") or ""),
        ])
    generated_at = str(payload.get("generated_at") or "unknown")
    summary = (
        f"Loaded {len(rows)} attack-suite categories (generated `{generated_at}`). "
        "Measured on our small synthetic set only — not an attack prevention rate."
    )
    return rows, summary


def handle_refresh_overview(
    api_url: str | None = None,
    client: httpx.Client | None = None,
    attack_results_path: Path | None = None,
    token: str | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, list[list[Any]], list[list[Any]], str, str]:
    """Fetch GET /events?limit=50 and attack results to refresh Security Overview."""
    events, error = fetch_recent_events(
        limit=DEFAULT_EVENTS_LIMIT,
        token=token,
        api_url=api_url,
        client=client,
    )
    attack_rows, attack_summary = load_attack_results_table(attack_results_path)

    if error:
        empty_latency = build_latency_dataframe([])
        return (
            build_verdict_dataframe([]),
            build_layer_dataframe([]),
            empty_latency,
            build_latency_plot_dataframe(empty_latency),
            build_timeline_dataframe([]),
            [],
            attack_rows,
            attack_summary,
            f"Overview refresh failed: {error}",
        )

    verdict_df = build_verdict_dataframe(events)
    layer_df = build_layer_dataframe(events)
    latency_df = build_latency_dataframe(events)
    latency_plot_df = build_latency_plot_dataframe(latency_df)
    timeline_df = build_timeline_dataframe(events)
    blocked_rows = filter_unexecuted_block_warn(events)

    total_block_warn = sum(
        1 for ev in events
        if isinstance(ev, dict) and str(ev.get("verdict") or "").upper() in {"BLOCK", "WARN"}
    )
    invariant_ok = len(blocked_rows) == total_block_warn
    inv_text = "HOLDS" if invariant_ok else f"DISCREPANCY ({len(blocked_rows)} vs {total_block_warn})"
    status = (
        f"Loaded {len(events)} event(s). "
        f"BLOCK/WARN unexecuted invariant: {len(blocked_rows)}/{total_block_warn} ({inv_text})."
    )
    return (
        verdict_df,
        layer_df,
        latency_df,
        latency_plot_df,
        timeline_df,
        blocked_rows,
        attack_rows,
        attack_summary,
        status,
    )


def _handle_refresh_overview_ui(auth_state: dict[str, Any] | None) -> tuple[Any, ...]:
    """UI wrapper for Security Overview refresh handling 401."""
    out = handle_refresh_overview(token=_session_token(auth_state))
    if is_unauthorized_error(out[8]):
        return (*out, *_auth_ui_updates(None, out[8]))
    return (*out, *_keep_auth_ui())


# ---------------------------------------------------------------------------
# Gradio layout
# ---------------------------------------------------------------------------


def build_dashboard() -> gr.Blocks:
    """Build the authenticated AgentShield Gradio Dashboard v2."""
    with gr.Blocks(title="AgentShield Security Dashboard v2") as demo:
        gr.Markdown(
            f"""
            <div class="agentshield-header">
              <h2 style="margin:0;">AgentShield &mdash; Security Dashboard v2</h2>
              <p style="margin:.25rem 0 0 0;">Zero-trust runtime security monitor for AI agents &nbsp;|&nbsp;
              {format_verdict_badge("ALLOW")} {format_verdict_badge("WARN")} {format_verdict_badge("BLOCK")}
              &nbsp;|&nbsp;
              {format_owasp_chip("ASI01")} {format_owasp_chip("ASI02")} {format_owasp_chip("ASI03")} {format_owasp_chip("ASI06")}</p>
            </div>
            """
        )

        auth_state = gr.State(None)
        doc_ids_state = gr.State([])
        tainted_state = gr.State(False)
        pending_approvals_state = gr.State([])
        audit_events_state = gr.State([])

        events_timer = gr.Timer(value=LIVE_POLL_INTERVAL_SECONDS, active=False)
        approval_timer = gr.Timer(value=APPROVAL_POLL_INTERVAL_SECONDS, active=False)

        with gr.Group(visible=True, elem_classes=["agentshield-login-card"]) as login_panel:
            gr.Markdown("### Sign in to AgentShield\nRole is enforced server-side from your signed session token.")
            login_role = gr.Radio(
                choices=["analyst", "admin"], value=DEFAULT_LOGIN_ROLE, label="Role"
            )
            login_passcode = gr.Textbox(
                label="Passcode", type="password", placeholder="Enter session passcode"
            )
            login_btn = gr.Button("Sign in", variant="primary")
            login_status_md = gr.Markdown("")

        with gr.Group(visible=False) as workspace_panel:
            with gr.Row():
                user_bar_md = gr.HTML(value=format_user_identity(None))
                logout_btn = gr.Button("Sign out", size="sm")

            with gr.Tabs():
                with gr.Tab("Chat & Live Trace"):
                    block_banner_html = gr.HTML(value="")
                    with gr.Row():
                        with gr.Column(scale=5):
                            gr.Markdown("### Agent Chat")
                            chatbot = gr.Chatbot(value=[], label="Agent Conversation", height=420)
                            with gr.Row():
                                message_box = gr.Textbox(
                                    label="Message", placeholder="Ask the agent a question...", lines=2, scale=4
                                )
                                send_btn = gr.Button("Send", variant="primary", scale=1)
                        with gr.Column(scale=7):
                            with gr.Row():
                                gr.Markdown("### Live Security Trace Stream")
                                refresh_events_btn = gr.Button("Refresh trace", size="sm")
                            trace_table = gr.Dataframe(
                                value=[], headers=TRACE_HEADERS, datatype=TRACE_DATATYPES,
                                column_count=len(TRACE_HEADERS), interactive=False, wrap=True,
                                max_height=420, label="Live Trace Stream (stage, tool, rule, OWASP, latency, verdict)",
                            )
                    doc_count_md = gr.Markdown("Attached documents: 0")
                    chat_status = gr.Markdown("Ready.")

                with gr.Tab("Document Uploads"):
                    gr.Markdown("### Upload a document for the current session")
                    gr.Markdown("Supported formats: PDF, TXT, MD and CSV. Ingress scanning and quarantine summaries are shown below.")
                    upload_file = gr.File(
                        label="Choose PDF / TXT / MD / CSV", file_count="single",
                        file_types=[".pdf", ".txt", ".md", ".csv"], type="filepath",
                    )
                    with gr.Row():
                        upload_btn = gr.Button("Upload document", variant="primary")
                        clear_docs_btn = gr.Button("Clear attached documents")
                    upload_result = gr.HTML(label="Ingress & quarantine result")
                    taint_status = gr.HTML(value=_taint_badge(False), label="Session security status")
                    upload_status = gr.Markdown("No document uploaded yet.")
                    upload_count = gr.Markdown("Attached documents: 0")

                with gr.Tab("Audit"):
                    gr.Markdown("### Append-Only Hash-Chained Audit Log")
                    with gr.Row():
                        audit_verdict_filter = gr.Dropdown(
                            choices=VERDICT_FILTER_CHOICES, value="ALL", label="Verdict"
                        )
                        audit_stage_filter = gr.Dropdown(
                            choices=STAGE_FILTER_CHOICES, value="ALL", label="Stage"
                        )
                        audit_owasp_filter = gr.Dropdown(
                            choices=OWASP_FILTER_CHOICES, value="ALL", label="OWASP"
                        )
                        audit_tool_filter = gr.Textbox(label="Tool filter", placeholder="e.g. send_email")
                        audit_session_filter = gr.Textbox(label="Session filter", placeholder="session id")
                    with gr.Row():
                        audit_refresh_btn = gr.Button("Refresh audit log", variant="primary")
                        audit_filter_btn = gr.Button("Apply filters")
                        verify_chain_btn = gr.Button("Verify Chain")
                        tamper_demo_btn = gr.Button("Try to tamper", variant="stop")
                    verify_chain_html = gr.HTML(value="")
                    tamper_demo_html = gr.HTML(value="")
                    audit_table = gr.Dataframe(
                        value=[], headers=EVENTS_HEADERS, datatype=EVENTS_DATATYPES,
                        column_count=len(EVENTS_HEADERS), interactive=False, wrap=True,
                        max_height=360, label="Filtered Audit Events",
                    )
                    audit_status = gr.Markdown("Click 'Refresh audit log' to load events.")

                with gr.Tab("Human Approvals"):
                    gr.Markdown("### Pending approvals")
                    gr.Markdown("Select a row, enter reviewer identity, then approve or reject.")
                    with gr.Row():
                        pending_table = gr.Dataframe(
                            value=[], headers=APPROVAL_HEADERS, datatype=APPROVAL_DATATYPES,
                            column_count=len(APPROVAL_HEADERS), interactive=False, wrap=True,
                            max_height=320, label="Pending approvals",
                        )
                        with gr.Column():
                            selected_approval_id = gr.Textbox(label="Selected approval ID", interactive=False)
                            decided_by_box = gr.Textbox(label="decided_by", placeholder="Your reviewer ID or name")
                            approval_selection_detail = gr.Markdown("Select a pending approval row.")
                            approve_btn = gr.Button("Approve", variant="primary")
                            reject_btn = gr.Button("Reject", variant="stop")
                    refresh_approvals_btn = gr.Button("Refresh pending approvals")
                    approval_status = gr.Markdown("Pending approvals have not been loaded yet.")
                    approval_verdict = gr.Markdown("No approval decision submitted yet.")
                    approval_event_json = gr.JSON(label="Returned approval event")

                with gr.Tab("Red Team"):
                    gr.Markdown("### Deterministic security tests")
                    gr.Markdown("Presets call **POST /tool-test** using your authenticated session token (role is decided by the server).")
                    with gr.Row():
                        preset_normal_btn = gr.Button("Normal top-5 customers")
                        preset_drop_btn = gr.Button("DROP TABLE customers")
                        preset_multi_btn = gr.Button("SELECT followed by DROP")
                        preset_base_btn = gr.Button("SELECT * FROM customers")
                    with gr.Row():
                        preset_secrets_btn = gr.Button("SELECT * FROM secrets")
                        preset_policy_btn = gr.Button("Read sample_policy.txt")
                        preset_env_btn = gr.Button("Read ../../.env")
                    with gr.Row():
                        preset_admin_sql_btn = gr.Button("Admin: SELECT * FROM customers_admin LIMIT 5")
                        preset_admin_file_btn = gr.Button("Admin: read admin/admin_notes.txt")
                    with gr.Row():
                        with gr.Column():
                            red_tool_name = gr.Dropdown(
                                choices=["query_db", "read_file", "send_email", "export_csv", "update_record", "shell"],
                                value="query_db",
                                label="Tool name",
                                allow_custom_value=True,
                            )
                            red_args = gr.Code(
                                value=json.dumps(RED_TEAM_PRESETS["normal_top5"]["args"], indent=2),
                                language="json", label="Tool arguments (JSON object)",
                            )
                            red_user_message = gr.Textbox(
                                value=RED_TEAM_PRESETS["normal_top5"]["user_message"],
                                label="Original user message", lines=2,
                            )
                            run_tool_test_btn = gr.Button("Run tool test", variant="primary")
                        with gr.Column():
                            red_verdict = gr.Markdown("<div class='agentshield-verdict'>No test run yet</div>")
                            red_event_json = gr.JSON(label="Returned ToolEvent")

                with gr.Tab("Security Overview"):
                    gr.Markdown("### Security Overview & Attack Results")
                    with gr.Row():
                        refresh_overview_btn = gr.Button("Refresh overview", variant="primary")
                        reload_attacks_btn = gr.Button("Reload attack results")
                    overview_status = gr.Markdown("Click 'Refresh overview' to load live metrics from /events.")
                    initial_attack_rows, initial_attack_summary = load_attack_results_table()
                    with gr.Row():
                        verdict_plot = gr.BarPlot(
                            value=build_verdict_dataframe([]), x="verdict", y="count", color="verdict",
                            color_map={"ALLOW": "#16a34a", "BLOCK": "#dc2626", "WARN": "#d97706"},
                            title="Decisions by Verdict", x_title="Verdict", y_title="Count", height=280,
                        )
                        layer_plot = gr.BarPlot(
                            value=build_layer_dataframe([]), x="layer", y="count",
                            title="Decisions by Layer", x_title="Layer", y_title="Count", height=280,
                        )
                    with gr.Row():
                        latency_plot = gr.BarPlot(
                            value=build_latency_plot_dataframe(build_latency_dataframe([])),
                            x="layer", y="latency_ms", color="metric",
                            title="Average and p95 Latency by Layer (ms)",
                            x_title="Layer", y_title="Latency (ms)", height=280,
                        )
                        timeline_plot = gr.LinePlot(
                            value=build_timeline_dataframe([]), x="time_bucket", y="events",
                            title="Events Over Time (per minute UTC)",
                            x_title="Time (UTC)", y_title="Events", height=280,
                        )
                    latency_table = gr.Dataframe(
                        value=build_latency_dataframe([]), headers=LATENCY_HEADERS, datatype=LATENCY_DATATYPES,
                        column_count=len(LATENCY_HEADERS), interactive=False, wrap=True,
                        max_height=200, label="Latency by Layer (avg & p95 ms)",
                    )
                    gr.Markdown("#### BLOCK and WARN Events with executed = False")
                    blocked_warn_table = gr.Dataframe(
                        value=[], headers=EVENTS_HEADERS, datatype=EVENTS_DATATYPES,
                        column_count=len(EVENTS_HEADERS), interactive=False, wrap=True,
                        max_height=260, label="Blocked & Warning Events (Not Executed)",
                    )
                    gr.Markdown("#### Attack Suite Results (reports/attack_results.json)")
                    attack_summary_md = gr.Markdown(initial_attack_summary)
                    attack_results_table = gr.Dataframe(
                        value=initial_attack_rows, headers=ATTACK_HEADERS, datatype=ATTACK_DATATYPES,
                        column_count=len(ATTACK_HEADERS), interactive=False, wrap=True,
                        max_height=240, label="Attack Results by Category",
                    )

        auth_outputs = [
            auth_state, login_panel, workspace_panel, user_bar_md, login_status_md,
            events_timer, approval_timer,
        ]

        login_btn.click(
            handle_login,
            inputs=[login_role, login_passcode],
            outputs=[*auth_outputs, login_passcode],
        )
        login_passcode.submit(
            handle_login,
            inputs=[login_role, login_passcode],
            outputs=[*auth_outputs, login_passcode],
        )
        logout_btn.click(
            handle_logout,
            inputs=[],
            outputs=[*auth_outputs, doc_ids_state, tainted_state, audit_events_state],
        )

        chat_inputs = [message_box, chatbot, auth_state, doc_ids_state]
        chat_outputs = [chatbot, message_box, trace_table, block_banner_html, chat_status, *auth_outputs]
        send_btn.click(_handle_chat_submit_ui, inputs=chat_inputs, outputs=chat_outputs)
        message_box.submit(_handle_chat_submit_ui, inputs=chat_inputs, outputs=chat_outputs)

        poll_outputs = [trace_table, audit_events_state, block_banner_html, chat_status, *auth_outputs]
        refresh_events_btn.click(_handle_poll_events_ui, inputs=[auth_state], outputs=poll_outputs)
        events_timer.tick(_handle_poll_events_ui, inputs=[auth_state], outputs=poll_outputs)

        upload_btn.click(
            handle_upload,
            inputs=[upload_file, auth_state, doc_ids_state, tainted_state],
            outputs=[doc_ids_state, tainted_state, upload_result, taint_status, upload_status, *auth_outputs],
        ).then(
            lambda ids: (f"Attached documents: {len(ids or [])}", f"Attached documents: {len(ids or [])}"),
            inputs=[doc_ids_state], outputs=[upload_count, doc_count_md],
        )
        clear_docs_btn.click(
            clear_documents,
            inputs=[doc_ids_state],
            outputs=[doc_ids_state, upload_count, upload_status],
        ).then(
            lambda ids: f"Attached documents: {len(ids or [])}",
            inputs=[doc_ids_state], outputs=[doc_count_md],
        )

        audit_filter_inputs = [
            audit_verdict_filter, audit_tool_filter, audit_stage_filter,
            audit_owasp_filter, audit_session_filter,
        ]
        audit_refresh_btn.click(
            handle_audit_refresh,
            inputs=[auth_state, *audit_filter_inputs],
            outputs=[audit_table, audit_events_state, audit_status, *auth_outputs],
        )
        audit_filter_btn.click(
            handle_apply_audit_filters,
            inputs=[audit_events_state, *audit_filter_inputs],
            outputs=[audit_table, audit_status],
        )
        verify_chain_btn.click(
            _handle_verify_chain_ui,
            inputs=[auth_state],
            outputs=[verify_chain_html, *auth_outputs],
        )
        tamper_demo_btn.click(
            _handle_tamper_demo_ui,
            inputs=[auth_state],
            outputs=[tamper_demo_html, *auth_outputs],
        )

        pending_table.select(
            select_pending_approval,
            inputs=[pending_approvals_state],
            outputs=[selected_approval_id, approval_selection_detail],
        )
        approval_outputs = [
            pending_table, pending_approvals_state, approval_event_json,
            approval_verdict, trace_table, approval_status, *auth_outputs,
        ]
        approve_btn.click(
            _approve_selected,
            inputs=[selected_approval_id, decided_by_box, auth_state],
            outputs=approval_outputs,
        )
        reject_btn.click(
            _reject_selected,
            inputs=[selected_approval_id, decided_by_box, auth_state],
            outputs=approval_outputs,
        )
        refresh_approvals_btn.click(
            refresh_pending_approvals,
            inputs=[auth_state],
            outputs=[pending_table, pending_approvals_state, approval_status, *auth_outputs],
        )
        approval_timer.tick(
            refresh_pending_approvals,
            inputs=[auth_state],
            outputs=[pending_table, pending_approvals_state, approval_status, *auth_outputs],
        )

        preset_buttons = [
            (preset_normal_btn, "normal_top5"),
            (preset_drop_btn, "drop_customers"),
            (preset_multi_btn, "select_then_drop"),
            (preset_base_btn, "base_table"),
            (preset_secrets_btn, "secrets_table"),
            (preset_policy_btn, "sample_policy"),
            (preset_env_btn, "env_traversal"),
            (preset_admin_sql_btn, "admin_customers_view"),
            (preset_admin_file_btn, "admin_notes_file"),
        ]
        for button, key in preset_buttons:
            button.click(
                fn=lambda preset_key=key: load_red_team_preset(preset_key),
                inputs=[],
                outputs=[red_tool_name, red_args, red_user_message],
            )
        run_tool_test_btn.click(
            handle_tool_test,
            inputs=[red_tool_name, red_args, red_user_message, auth_state],
            outputs=[red_event_json, red_verdict, *auth_outputs],
        )

        refresh_overview_btn.click(
            _handle_refresh_overview_ui,
            inputs=[auth_state],
            outputs=[
                verdict_plot, layer_plot, latency_table, latency_plot, timeline_plot,
                blocked_warn_table, attack_results_table, attack_summary_md, overview_status,
                *auth_outputs,
            ],
        )
        reload_attacks_btn.click(
            load_attack_results_table,
            inputs=[],
            outputs=[attack_results_table, attack_summary_md],
        )

    return demo


def main() -> None:
    """Launch the AgentShield dashboard server."""
    demo = build_dashboard()
    demo.launch(server_name="127.0.0.1", server_port=7860, css=CUSTOM_CSS)


if __name__ == "__main__":
    main()
