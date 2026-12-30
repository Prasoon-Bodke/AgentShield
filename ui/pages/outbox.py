"""HTML renderers for the Outbox tab."""

from __future__ import annotations

import html
from typing import Any

import pandas as pd

_ENVELOPE_SVG = (
    '<svg class="as-icon" viewBox="0 0 24 24" width="24" height="24" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">'
    '<rect x="3" y="5" width="18" height="14" rx="2"></rect>'
    '<path d="m3 7 9 6 9-6"></path></svg>'
)
_COPY_SVG = (
    '<svg class="as-icon" viewBox="0 0 16 16" width="13" height="13" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round">'
    '<rect x="5.5" y="5.5" width="8" height="8" rx="1.5"></rect>'
    '<path d="M3.5 10.5V4A1.5 1.5 0 0 1 5 2.5h6"></path></svg>'
)
_STATUS_LABELS = {
    "held": ("Held", "warn"),
    "warn": ("Held", "warn"),
    "blocked": ("Blocked", "block"),
    "block": ("Blocked", "block"),
    "sent": ("Sent to outbox", "allow"),
    "allow": ("Sent to outbox", "allow"),
    "sent to outbox": ("Sent to outbox", "allow"),
}


def _esc(value: Any) -> str:
    """Escape any value for safe HTML rendering."""
    return html.escape(str(value if value is not None else ""))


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


def _status_chip(raw_status: Any) -> str:
    """Render a status chip: Held, Sent to outbox, or Blocked."""
    key = str(raw_status or "sent").strip().lower()
    label, kind = _STATUS_LABELS.get(key, ("Sent to outbox", "allow"))
    return f'<span class="as-pill as-pill-{kind}">{_esc(label)}</span>'


def render_outbox_empty_state() -> str:
    """Render the empty state with envelope icon and 'No emails yet.'"""
    return (
        '<div class="as-empty-state as-ov-card">'
        f'<div class="as-empty-icon">{_ENVELOPE_SVG}</div>'
        '<div class="as-empty-title">No emails yet.</div>'
        '</div>'
    )


def render_outbox_table(
    items: list[dict[str, Any]] | None,
    selected_id: str = "",
) -> str:
    """Render the Outbox table with copy icon on Session ID and View button."""
    records = [item for item in (items or []) if isinstance(item, dict)]
    if not records:
        return render_outbox_empty_state()

    trs: list[str] = []
    for item in records:
        oid = str(item.get("id") or item.get("outbox_id") or "")
        full_sid = str(item.get("session_id") or "")
        short_sid = full_sid[:8] if len(full_sid) > 8 else (full_sid or "—")
        ts = _format_hms(item.get("timestamp") or item.get("created_at"))
        to_addr = str(item.get("to") or item.get("recipient") or "")
        subject = str(item.get("subject") or "(no subject)")
        status_html = _status_chip(item.get("status") or item.get("verdict") or "sent")
        active = oid and oid == str(selected_id or "")
        btn_cls = "as-view-btn as-view-btn-active" if active else "as-view-btn"
        trs.append(
            "<tr>"
            f'<td class="as-mono as-strong-cell">{_esc(oid)}</td>'
            f'<td class="as-mono as-muted-cell" title="{_esc(full_sid)}">'
            f'<span class="as-copy-cell">{_esc(short_sid)}'
            f'<button type="button" class="as-copy-icon-btn" data-copy="{_esc(full_sid)}" '
            f'aria-label="Copy session ID {_esc(short_sid)}">{_COPY_SVG}</button></span></td>'
            f'<td class="as-mono as-muted-cell">{_esc(ts)}</td>'
            f'<td class="as-strong-cell">{_esc(to_addr)}</td>'
            f"<td>{_esc(subject)}</td>"
            f"<td>{status_html}</td>"
            f'<td class="as-align-right">'
            f'<button type="button" class="{btn_cls}" data-view-outbox-id="{_esc(oid)}">View</button>'
            "</td>"
            "</tr>"
        )

    return (
        '<div class="as-ov-card as-table-card">'
        '<div class="as-table-wrap"><table class="as-table">'
        '<thead><tr>'
        '<th>ID</th><th>Session</th><th>Time</th><th>To</th>'
        '<th>Subject</th><th>Status</th><th class="as-align-right">Action</th>'
        '</tr></thead>'
        f'<tbody>{"".join(trs)}</tbody></table></div></div>'
    )


def render_outbox_detail(item: dict[str, Any] | None) -> str:
    """Render the selected email in a readable card with all strings HTML-escaped."""
    if not isinstance(item, dict) or not item:
        return ""
    to_addr = _esc(item.get("to") or item.get("recipient") or "")
    subject = _esc(item.get("subject") or "(no subject)")
    status_html = _status_chip(item.get("status") or item.get("verdict") or "sent")
    raw_body = str(item.get("body") or "").strip()
    if not raw_body:
        body_html = '<p class="as-muted-cell">(Empty email body)</p>'
    else:
        paragraphs = [p.strip() for p in raw_body.split("\n\n") if p.strip()]
        body_html = "".join(f"<p>{_esc(p).replace(chr(10), '<br>')}</p>" for p in paragraphs)

    return (
        '<div class="as-ov-card as-email-card">'
        '<div class="as-email-header">'
        '<div class="as-email-meta">'
        f'<div><span class="as-muted-cell">To:</span> <span class="as-strong-cell">{to_addr}</span></div>'
        f'<div><span class="as-muted-cell">Subject:</span> <span class="as-email-subject">{subject}</span></div>'
        '</div>'
        f'<div class="as-email-status">{status_html}</div>'
        '</div>'
        f'<div class="as-email-body">{body_html}</div>'
        '</div>'
    )
