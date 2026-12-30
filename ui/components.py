"""Escaped HTML building blocks for the AgentShield UI."""

from __future__ import annotations

import html
from typing import Any

_VERDICTS = {"ALLOW", "WARN", "BLOCK"}
_BADGE_KINDS = {"allow", "warn", "block", "info", "muted"}
_BANNER_KINDS = {"allow", "warn", "block", "info", "loading"}
_SPINNER_HTML = '<span class="as-spinner" aria-hidden="true"></span>'

_DOT_SVG = (
    '<svg class="as-icon" viewBox="0 0 16 16" width="12" height="12" aria-hidden="true">'
    '<circle cx="8" cy="8" r="4" fill="currentColor"></circle></svg>'
)
_WARN_SVG = (
    '<svg class="as-icon" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M8 2.2 14.2 13H1.8L8 2.2Z"></path><path d="M8 6.3v3.3"></path>'
    '<circle cx="8" cy="11.3" r="0.5" fill="currentColor" stroke="none"></circle></svg>'
)
_BLOCK_SVG = (
    '<svg class="as-icon" viewBox="0 0 16 16" width="12" height="12" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">'
    '<path d="M4 4l8 8M12 4l-8 8"></path></svg>'
)
_CLOSE_SVG = (
    '<svg class="as-icon" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round">'
    '<path d="M4 4l8 8M12 4l-8 8"></path></svg>'
)
_TOOL_SVG = (
    '<svg class="as-icon" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M5.5 4.5 2 8l3.5 3.5"></path><path d="M10.5 4.5 14 8l-3.5 3.5"></path>'
    '<path d="M9 3.5 7 12.5"></path></svg>'
)
_FILE_SVG = (
    '<svg class="as-icon" viewBox="0 0 20 20" width="18" height="18" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M6 3h5l4 4v10H6V3Z"></path><path d="M11 3v4h4"></path>'
    '<path d="M8.5 11h3.5M8.5 13.5h3.5"></path></svg>'
)
_SHIELD_SVG = (
    '<svg class="as-icon" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M8 1.8 13 3.6v4.2c0 3-2.1 5.1-5 6.4-2.9-1.3-5-3.4-5-6.4V3.6L8 1.8Z"></path></svg>'
)


def _esc(value: Any) -> str:
    """Escape a value for safe HTML text or attribute insertion."""
    return html.escape(str(value if value is not None else ""))


def mono(text: Any) -> str:
    """Render text in monospace for IDs, SQL and file paths."""
    return f'<code class="as-mono">{_esc(text)}</code>'


def tool_label(name: Any) -> str:
    """Render a tool name with a small line icon and monospace text."""
    return f'<span class="as-tool">{_TOOL_SVG}<code class="as-mono">{_esc(name)}</code></span>'


def verdict_pill(verdict: Any, owasp: str | None = None) -> str:
    """Render a verdict chip: ALLOW, WARN [ASI01] or BLOCK [ASI02]."""
    raw = str(verdict or "UNKNOWN").strip().upper()
    missing = raw not in _VERDICTS
    kind = "muted" if missing else raw.lower()
    label = raw
    code = str(owasp or "").strip().upper()
    if raw != "ALLOW" and code:
        label = f"{raw} [{code}]"
    return f'<span class="as-pill as-pill-{kind}">{_esc(label)}</span>'


def stage_chip(stage: Any) -> str:
    """Render an enforcement stage chip."""
    text = str(stage or "").strip().upper() or "UNKNOWN"
    return f'<span class="as-chip as-chip-stage">{_esc(text)}</span>'


def owasp_chip(owasp: Any) -> str:
    """Render an OWASP Agentic ID chip, or a dash when it is empty."""
    code = str(owasp or "").strip().upper()
    if not code:
        return '<span class="as-chip as-owasp as-owasp-empty">\u2014</span>'
    kind = code.lower() if code in {"ASI01", "ASI02", "ASI03", "ASI06"} else "other"
    return f'<span class="as-chip as-owasp as-owasp-{kind}">{_esc(code)}</span>'


def attachment_chip(filename: Any, status: Any, doc_id: Any = "", removable: bool = True) -> str:
    """Render an attached document chip with a file icon, status line and remove cross."""
    name = str(filename or "document")
    remove_html = ""
    if removable:
        remove_html = (
            f'<button type="button" class="as-attachment-remove" '
            f'data-remove-doc-id="{_esc(doc_id)}" aria-label="Remove {_esc(name)}">'
            f"{_CLOSE_SVG}</button>"
        )
    return (
        '<div class="as-attachment-chip">'
        f'<span class="as-attachment-icon">{_FILE_SVG}</span>'
        '<span class="as-attachment-meta">'
        f'<span class="as-attachment-name">{_esc(name)}</span>'
        f'<span class="as-attachment-status">{_esc(status)}</span>'
        "</span>"
        f"{remove_html}</div>"
    )


def status_badge(kind: Any, text: Any) -> str:
    """Render a small status badge with a dot or line icon."""
    safe_kind = str(kind or "muted").strip().lower()
    if safe_kind not in _BADGE_KINDS:
        safe_kind = "muted"
    if safe_kind == "warn":
        icon = _WARN_SVG
    elif safe_kind == "block":
        icon = _BLOCK_SVG
    else:
        icon = _DOT_SVG
    return (
        f'<span class="as-badge as-badge-{safe_kind}">{icon}'
        f'<span class="as-badge-text">{_esc(text)}</span></span>'
    )


def banner(kind: Any, text: Any, dismissible: bool = False) -> str:
    """Render a full-width status banner with escaped text."""
    safe_kind = str(kind or "info").strip().lower()
    if safe_kind not in _BANNER_KINDS:
        safe_kind = "info"
    if safe_kind == "loading":
        icon = _SPINNER_HTML
    elif safe_kind in {"warn", "block"}:
        icon = _SHIELD_SVG
    else:
        icon = _DOT_SVG
    close = ""
    if dismissible:
        close = (
            '<button type="button" class="as-banner-close" aria-label="Dismiss">'
            f"{_CLOSE_SVG}</button>"
        )
    return (
        f'<div class="as-banner as-banner-{safe_kind}" role="status">'
        f'<span class="as-banner-icon">{icon}</span>'
        f'<span class="as-banner-text">{_esc(text)}</span>{close}</div>'
    )


def card(title: Any, body_html: str) -> str:
    """Render a bordered card around trusted, already-escaped body HTML."""
    return (
        '<section class="as-card">'
        f'<h3 class="as-card-title">{_esc(title)}</h3>'
        f'<div class="as-card-body">{body_html}</div>'
        "</section>"
    )


def stat_card(label: Any, value: Any, hint: Any = "") -> str:
    """Render a KPI card with label, value and an optional hint line."""
    hint_html = f'<div class="as-stat-hint">{_esc(hint)}</div>' if str(hint or "") else ""
    return (
        '<div class="as-stat">'
        f'<div class="as-stat-label">{_esc(label)}</div>'
        f'<div class="as-stat-value">{_esc(value)}</div>'
        f"{hint_html}</div>"
    )
