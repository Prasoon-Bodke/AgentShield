"""Reusable System and empty state HTML components applied across tabs."""

from __future__ import annotations

import html
from typing import Any

_WIFI_OFF_SVG = (
    '<svg class="as-icon" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M1 1l22 22"></path><path d="M16.72 11.06A10.94 10.94 0 0 1 19 12.55"></path>'
    '<path d="M5 12.55a10.94 10.94 0 0 1 5.17-2.39"></path>'
    '<path d="M10.71 5.05A16 16 0 0 1 22.58 9"></path>'
    '<path d="M1.42 9a15.91 15.91 0 0 1 4.7-2.88"></path>'
    '<path d="M8.53 16.11a6 6 0 0 1 6.95 0"></path>'
    '<circle cx="12" cy="20" r="1" fill="currentColor"></circle></svg>'
)
_LOCK_SVG = (
    '<svg class="as-icon" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'
    '<rect x="5" y="11" width="14" height="10" rx="2"></rect>'
    '<path d="M8 11V7a4 4 0 0 1 8 0v4"></path></svg>'
)
_CLOCK_SVG = (
    '<svg class="as-icon" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'
    '<circle cx="12" cy="12" r="9"></circle><path d="M12 7v5l3 2"></path></svg>'
)
_SHIELD_SVG = (
    '<svg class="as-icon" viewBox="0 0 24 24" width="24" height="24" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 2.5 19.5 5.2v6.3c0 4.5-3.2 7.7-7.5 9.6-4.3-1.9-7.5-5.1-7.5-9.6V5.2L12 2.5Z"></path></svg>'
)
_WARN_SVG = (
    '<svg class="as-icon" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 3.5 21 19H3L12 3.5Z"></path><path d="M12 9.5v4.5"></path>'
    '<circle cx="12" cy="16.5" r="0.6" fill="currentColor" stroke="none"></circle></svg>'
)

EMPTY_CHAT_EXAMPLES: tuple[str, ...] = (
    "Show the top five customers by balance",
    "Summarise this document",
    "Which customers are in Pune",
)


def _esc(value: Any) -> str:
    """Escape any value for safe HTML rendering."""
    return html.escape(str(value if value is not None else ""))


def render_backend_unreachable_banner(
    text: str = "Cannot reach the AgentShield server. Retrying.",
) -> str:
    """Render the amber backend-unreachable banner."""
    return (
        '<div class="as-sys-banner as-sys-warn" role="alert">'
        f'<span class="as-sys-icon">{_WIFI_OFF_SVG}</span>'
        f'<span>{_esc(text)}</span></div>'
    )


def render_session_expired_card(
    text: str = "Your session expired. Please sign in again.",
) -> str:
    """Render the session-expired card (shown only after a 401 on a user action)."""
    return (
        '<div class="as-sys-card" role="alert">'
        '<div class="as-sys-row">'
        f'<span class="as-sys-circle">{_LOCK_SVG}</span>'
        f'<span class="as-sys-text">{_esc(text)}</span>'
        '</div></div>'
    )


def render_rate_limit_card(
    text: str = "The AI service is busy. Actions are held for approval until it is back.",
) -> str:
    """Render the rate-limit notice card."""
    return (
        '<div class="as-sys-card as-sys-card-warn" role="status">'
        '<div class="as-sys-row">'
        f'<span class="as-sys-circle as-sys-circle-warn">{_CLOCK_SVG}</span>'
        f'<span class="as-sys-text">{_esc(text)}</span>'
        '</div></div>'
    )


def render_empty_chat_state() -> str:
    """Render the centered empty chat state with shield icon and three example prompt chips."""
    chips = "".join(
        f'<button type="button" class="as-example-chip" data-example-prompt="{_esc(p)}">'
        f'{_esc(p)}</button>'
        for p in EMPTY_CHAT_EXAMPLES
    )
    return (
        '<div class="as-empty-chat">'
        f'<div class="as-empty-chat-icon">{_SHIELD_SVG}</div>'
        '<div class="as-empty-chat-title">Ask a question to get started</div>'
        f'<div class="as-empty-chat-chips">{chips}</div>'
        '</div>'
    )


def render_models_loading_banner(
    text: str = "Safety models are loading. Uploaded documents are held until they are ready.",
) -> str:
    """Render the models-loading status banner."""
    return (
        '<div class="as-sys-banner as-sys-loading" role="status">'
        '<span class="as-spinner" aria-hidden="true"></span>'
        f'<span>{_esc(text)}</span></div>'
    )


def render_models_unavailable_banner(
    text: str = "Document scanner unavailable. All uploaded documents are quarantined until it is back.",
) -> str:
    """Render the models-unavailable warning banner."""
    return (
        '<div class="as-sys-banner as-sys-warn" role="alert">'
        f'<span class="as-sys-icon">{_WARN_SVG}</span>'
        f'<span>{_esc(text)}</span></div>'
    )
