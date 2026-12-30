"""HTML renderers and pagination helpers for the Audit tab."""

from __future__ import annotations

import html
import math
from typing import Any

import pandas as pd

from ui.components import stage_chip, verdict_pill
from ui.messages import derive_owasp, format_tool_args_sentence, reason_sentence

PAGE_SIZE = 8

_CHECK_CIRCLE_SVG = (
    '<svg class="as-icon" viewBox="0 0 20 20" width="20" height="20" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">'
    '<circle cx="10" cy="10" r="8"></circle><path d="m6.5 10.2 2.3 2.3 4.7-4.8"></path></svg>'
)
_LOCK_SVG = (
    '<svg class="as-icon" viewBox="0 0 20 20" width="18" height="18" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'
    '<rect x="4" y="9" width="12" height="8" rx="2"></rect>'
    '<path d="M7 9V6.5a3 3 0 0 1 6 0V9"></path></svg>'
)
_ALERT_SVG = (
    '<svg class="as-icon" viewBox="0 0 20 20" width="20" height="20" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">'
    '<circle cx="10" cy="10" r="8"></circle><path d="M10 6v4.5"></path>'
    '<circle cx="10" cy="13.5" r="0.6" fill="currentColor" stroke="none"></circle></svg>'
)

_TOOL_LABELS = {
    "query_db": "Query database",
    "read_file": "File read",
    "send_email": "Send email",
    "export_csv": "Export CSV",
    "update_record": "Update record",
    "shell": "Shell command",
    "document_scan": "Document scan",
    "doc_scan": "Document scan",
}

_STAGE_LABELS = {
    "DETERMINISTIC": "Rules",
    "SQL": "Rules",
    "RULES": "Rules",
    "INGRESS": "Ingress",
    "DOCUMENT_SCAN": "Ingress",
    "SEMANTIC": "Safety check",
    "JUDGE": "Safety check",
    "HUMAN": "Human",
    "APPROVAL": "Human",
    "OUTPUT": "Output",
    "EGRESS": "Output",
}


def _esc(value: Any) -> str:
    """Escape any value for safe HTML rendering."""
    return html.escape(str(value if value is not None else ""))


def short_session_id(session_id: Any, max_len: int = 8) -> str:
    """Shorten long session IDs for compact table display."""
    raw = str(session_id or "").strip()
    if not raw:
        return "—"
    if len(raw) <= max_len:
        return raw
    return raw[:max_len]


def _format_hms(raw_ts: Any) -> str:
    """Format an ISO timestamp as HH:MM:SS."""
    text = str(raw_ts or "").strip()
    if not text:
        return "—"
    try:
        dt = pd.to_datetime(text, utc=True, errors="coerce")
        if pd.notna(dt):
            return dt.strftime("%H:%M:%S")
    except Exception:
        pass
    return text[:8]


def _human_tool(raw: Any) -> str:
    """Map tool codes to readable labels."""
    key = str(raw or "").strip().lower()
    if key in _TOOL_LABELS:
        return _TOOL_LABELS[key]
    return str(raw or "Unknown").strip().replace("_", " ").capitalize()


def _human_stage(raw: Any) -> str:
    """Map stage codes to concise labels."""
    key = str(raw or "").strip().upper()
    return _STAGE_LABELS.get(key, key.title().replace("_", " ") if key else "Rules")


def _what_happened(event: dict[str, Any]) -> str:
    """Describe what happened in one plain-English sentence without JSON."""
    verdict = str(event.get("verdict") or "").strip().upper()
    reason = str(event.get("reason") or event.get("approval_reason") or "").strip()
    if verdict == "ALLOW" and not reason and event.get("args"):
        return format_tool_args_sentence(event.get("tool_name") or event.get("tool"), event.get("args"))
    if verdict == "ALLOW" and reason.upper() in {"ALLOWED_READ_ONLY_SELECT", "ALLOWED_TOOL_CALL"} and event.get("args"):
        return format_tool_args_sentence(event.get("tool_name") or event.get("tool"), event.get("args"))
    if reason:
        return reason_sentence(reason)
    if event.get("error"):
        return str(event["error"]).strip()
    return "No additional detail was provided."


def render_verify_chain_card(result: dict[str, Any] | None, error: str | None = None) -> str:
    """Render the green intact card or red broken card for Verify chain."""
    if error:
        return (
            '<div class="as-audit-result as-audit-result-bad" role="alert">'
            f'<span class="as-audit-res-icon">{_ALERT_SVG}</span>'
            f'<span>Could not verify the audit log: {_esc(error)}</span></div>'
        )
    payload = result or {}
    rows = int(payload.get("rows") or 0)
    if bool(payload.get("intact", False)):
        return (
            '<div class="as-audit-result as-audit-result-ok" role="status">'
            f'<span class="as-audit-res-icon">{_CHECK_CIRCLE_SVG}</span>'
            f'<span>The audit log is intact ({rows} entries).</span></div>'
        )
    broken_at = payload.get("broken_at")
    if broken_at is not None:
        msg = f"The audit log broke at entry {_esc(broken_at)} ({rows} entries checked)."
    else:
        msg = f"The audit log integrity check failed ({rows} entries checked)."
    return (
        '<div class="as-audit-result as-audit-result-bad" role="alert">'
        f'<span class="as-audit-res-icon">{_ALERT_SVG}</span>'
        f'<span>{msg}</span></div>'
    )


def render_tamper_card(result: dict[str, Any] | None, error: str | None = None) -> str:
    """Render the tamper-attempt refusal card."""
    if error:
        return (
            '<div class="as-audit-result as-audit-result-bad" role="alert">'
            f'<span class="as-audit-res-icon">{_LOCK_SVG}</span>'
            f'<span>Could not run the tamper check: {_esc(error)}</span></div>'
        )
    payload = result or {}
    if bool(payload.get("refused", False)):
        return (
            '<div class="as-audit-result as-audit-result-refused" role="status">'
            f'<span class="as-audit-res-icon">{_LOCK_SVG}</span>'
            '<span>The attempt to edit a log entry was refused.</span></div>'
        )
    return (
        '<div class="as-audit-result as-audit-result-bad" role="alert">'
        f'<span class="as-audit-res-icon">{_ALERT_SVG}</span>'
        '<span>Warning: the tamper attempt was not refused.</span></div>'
    )


def filter_audit_entries(
    events: list[dict[str, Any]] | None,
    *,
    verdict: str = "All",
    tool: str = "All tools",
    stage: str = "All stages",
    owasp: str = "All codes",
    search: str = "",
    session_id: str = "",
) -> list[dict[str, Any]]:
    """Filter audit entries by verdict, tool, stage, OWASP, free-text search, and session."""
    v = (verdict or "All").strip().upper()
    t = (tool or "All tools").strip().lower()
    s = (stage or "All stages").strip().upper()
    o = (owasp or "All codes").strip().upper()
    q = (search or "").strip().lower()
    sid = (session_id or "").strip().lower()

    matched: list[dict[str, Any]] = []
    for ev in events or []:
        if not isinstance(ev, dict):
            continue
        ev_verdict = str(ev.get("verdict") or "").strip().upper()
        ev_tool = str(ev.get("tool_name") or ev.get("tool") or "").strip()
        ev_stage_raw = str(ev.get("stage") or ev.get("layer") or "").strip().upper()
        ev_stage_label = _human_stage(ev_stage_raw).upper()
        ev_owasp = derive_owasp(str(ev.get("reason") or ""), ev.get("owasp"))
        ev_sid = str(ev.get("session_id") or "")
        ev_role = str(ev.get("role") or "")
        ev_desc = _what_happened(ev)

        if v not in {"ALL", ""} and ev_verdict != v:
            continue
        if t not in {"all tools", "all", ""} and t not in ev_tool.lower() and t not in _human_tool(ev_tool).lower():
            continue
        if s not in {"ALL STAGES", "ALL", ""} and s not in {ev_stage_raw, ev_stage_label}:
            continue
        if o not in {"ALL CODES", "ALL", ""} and ev_owasp != o:
            continue
        if sid and sid not in ev_sid.lower():
            continue
        if q:
            haystack = " ".join([ev_tool, _human_tool(ev_tool), ev_desc, ev_role, ev_sid, ev_owasp, ev_verdict]).lower()
            if q not in haystack:
                continue
        matched.append(ev)
    return matched


def paginate_events(
    events: list[dict[str, Any]] | None,
    page: int = 1,
    page_size: int = PAGE_SIZE,
) -> tuple[list[dict[str, Any]], int, int, int, int]:
    """Slice events for a 1-indexed page and return (slice, page, total_pages, start_idx, end_idx)."""
    items = list(events or [])
    total = len(items)
    if total == 0:
        return [], 1, 1, 0, 0
    size = max(1, int(page_size))
    total_pages = max(1, math.ceil(total / size))
    current = max(1, min(int(page or 1), total_pages))
    start = (current - 1) * size
    end = min(start + size, total)
    return items[start:end], current, total_pages, start + 1, end


def render_audit_table(
    events: list[dict[str, Any]] | None,
    page: int = 1,
    page_size: int = PAGE_SIZE,
) -> tuple[str, str, int, int]:
    """Render the 9-column Audit table HTML and pagination label."""
    total = len(events or [])
    page_items, current, total_pages, start_idx, end_idx = paginate_events(events, page, page_size)

    if not page_items:
        body = (
            '<tr><td colspan="9" class="as-table-empty">'
            'No audit entries match the current filters.'
            '</td></tr>'
        )
        summary = "Showing 0 of 0 entries"
    else:
        trs: list[str] = []
        for ev in page_items:
            ts = _esc(_format_hms(ev.get("timestamp")))
            full_sid = str(ev.get("session_id") or "")
            short_sid = _esc(short_session_id(full_sid))
            role_raw = str(ev.get("role") or "unknown").strip()
            role = _esc(role_raw.capitalize())
            tool = _esc(_human_tool(ev.get("tool_name") or ev.get("tool")))
            stage_html = stage_chip(_human_stage(ev.get("stage") or ev.get("layer")))
            verdict = str(ev.get("verdict") or "UNKNOWN").strip().upper()
            reason = str(ev.get("reason") or ev.get("approval_reason") or "").strip()
            owasp = derive_owasp(reason, ev.get("owasp"))
            pill = verdict_pill(verdict, owasp)
            what = _esc(_what_happened(ev))
            executed = bool(ev.get("executed", False))
            exec_cls = "as-exec-yes" if executed else "as-exec-no"
            exec_text = "Yes" if executed else "No"
            try:
                ms = float(ev.get("latency_ms", 0.0) or 0.0)
                ms_str = f"{ms:.0f} ms" if ms >= 1 or ms == 0 else f"{ms:.2f} ms"
            except (TypeError, ValueError):
                ms_str = "—"
            trs.append(
                "<tr>"
                f'<td class="as-mono as-muted-cell">{ts}</td>'
                f'<td class="as-mono as-muted-cell" title="{_esc(full_sid)}">{short_sid}</td>'
                f"<td>{role}</td>"
                f'<td class="as-strong-cell">{tool}</td>'
                f"<td>{stage_html}</td>"
                f"<td>{pill}</td>"
                f"<td>{what}</td>"
                f'<td><span class="as-exec-chip {exec_cls}">{exec_text}</span></td>'
                f'<td class="as-align-right as-mono as-muted-cell">{_esc(ms_str)}</td>'
                "</tr>"
            )
        body = "".join(trs)
        summary = f"Showing {start_idx}–{end_idx} of {total} entries (page {current} of {total_pages})"

    table_html = (
        '<div class="as-ov-card as-table-card">'
        '<div class="as-table-wrap">'
        '<table class="as-table">'
        '<thead><tr>'
        '<th>Time</th><th>Session</th><th>Role</th><th>Tool</th>'
        '<th>Stage</th><th>Verdict</th><th>What happened</th>'
        '<th>Executed</th><th class="as-align-right">Time in ms</th>'
        '</tr></thead>'
        f'<tbody>{body}</tbody>'
        '</table></div></div>'
    )
    return table_html, summary, current, total_pages
