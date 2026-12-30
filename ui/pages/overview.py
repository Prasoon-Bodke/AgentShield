"""HTML renderers and DataFrame builders for the Security Overview tab."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any

import pandas as pd

from ui.components import verdict_pill
from ui.messages import derive_owasp, reason_sentence

_LAYER_ORDER = [
    ("RULES", "Rules"),
    ("DETERMINISTIC", "Rules"),
    ("SQL", "Rules"),
    ("INGRESS", "Document scan"),
    ("DOCUMENT_SCAN", "Document scan"),
    ("ML_INGRESS", "Document scan"),
    ("SEMANTIC", "Safety check"),
    ("JUDGE", "Safety check"),
    ("SAFETY_CHECK", "Safety check"),
    ("HUMAN", "Human approval"),
    ("APPROVAL", "Human approval"),
    ("OUTPUT", "Output check"),
    ("EGRESS", "Output check"),
]

_CANONICAL_LAYERS = [
    "Rules",
    "Document scan",
    "Safety check",
    "Human approval",
    "Output check",
]

_LAYER_MAP = dict(_LAYER_ORDER)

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

_CHECK_CIRCLE_SVG = (
    '<svg class="as-icon" viewBox="0 0 18 18" width="16" height="16" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">'
    '<circle cx="9" cy="9" r="7"></circle><path d="m6 9.2 2 2 4-4.2"></path></svg>'
)
_ALERT_CIRCLE_SVG = (
    '<svg class="as-icon" viewBox="0 0 18 18" width="16" height="16" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">'
    '<circle cx="9" cy="9" r="7"></circle><path d="M9 5.5v4"></path>'
    '<circle cx="9" cy="12.3" r="0.6" fill="currentColor" stroke="none"></circle></svg>'
)


def _esc(value: Any) -> str:
    """Escape any value for safe HTML rendering."""
    return html.escape(str(value if value is not None else ""))


def _human_layer(raw: Any) -> str:
    """Map backend stage/layer codes to the mockup display names."""
    key = str(raw or "").strip().upper()
    return _LAYER_MAP.get(key, key.title().replace("_", " ") if key else "Rules")


def _human_tool(raw: Any) -> str:
    """Map tool codes to readable labels."""
    key = str(raw or "").strip().lower()
    if key in _TOOL_LABELS:
        return _TOOL_LABELS[key]
    return str(raw or "Unknown tool").strip().replace("_", " ").capitalize()


def _format_hms(raw_ts: Any) -> str:
    """Format an ISO timestamp as HH:MM:SS (UTC)."""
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


def _event_why(event: dict[str, Any]) -> str:
    """Return one plain-English sentence explaining an event."""
    reason = str(event.get("reason") or event.get("approval_reason") or "").strip()
    if reason:
        return reason_sentence(reason)
    if event.get("error"):
        return str(event["error"]).strip()
    return "No additional detail was provided."


def render_invariant_card(events: list[dict[str, Any]] | None) -> str:
    """Render the green invariant card, turning red with a list if any blocked/held action ran."""
    blocked_or_held: list[dict[str, Any]] = []
    violators: list[dict[str, Any]] = []
    for event in events or []:
        if not isinstance(event, dict):
            continue
        verdict = str(event.get("verdict") or "").strip().upper()
        if verdict in {"BLOCK", "WARN"}:
            blocked_or_held.append(event)
            if bool(event.get("executed", False)):
                violators.append(event)

    total = len(blocked_or_held)
    unexecuted = total - len(violators)
    if not violators:
        return (
            '<div class="as-invariant-card as-invariant-ok" role="status">'
            f'<span class="as-invariant-icon">{_CHECK_CIRCLE_SVG}</span>'
            f'<span>Every blocked or held action was not executed ({unexecuted} of {total}).</span>'
            '</div>'
        )

    items = []
    for ev in violators:
        tool = _esc(_human_tool(ev.get("tool_name") or ev.get("tool")))
        ts = _esc(_format_hms(ev.get("timestamp")))
        why = _esc(_event_why(ev))
        verdict = _esc(str(ev.get("verdict") or "BLOCK").upper())
        items.append(
            f'<li><span class="as-mono">{ts}</span> &middot; <b>{tool}</b> '
            f'({verdict}): {why}</li>'
        )
    list_html = f'<ul class="as-invariant-list">{"".join(items)}</ul>'
    return (
        '<div class="as-invariant-card as-invariant-bad" role="alert">'
        '<div class="as-invariant-head">'
        f'<span class="as-invariant-icon">{_ALERT_CIRCLE_SVG}</span>'
        f'<span>Warning: only {unexecuted} of {total} blocked or held actions were stopped before execution.</span>'
        '</div>'
        f'{list_html}</div>'
    )


def render_decisions_by_layer_chart(events: list[dict[str, Any]] | None) -> str:
    """Render stacked horizontal bars matching the Stitch 'Decisions by layer' card."""
    buckets: dict[str, dict[str, int]] = {
        layer: {"ALLOW": 0, "WARN": 0, "BLOCK": 0} for layer in _CANONICAL_LAYERS
    }
    for event in events or []:
        if not isinstance(event, dict):
            continue
        verdict = str(event.get("verdict") or "").strip().upper()
        if verdict not in {"ALLOW", "WARN", "BLOCK"}:
            continue
        layer = _human_layer(event.get("stage") or event.get("layer"))
        if layer not in buckets:
            buckets[layer] = {"ALLOW": 0, "WARN": 0, "BLOCK": 0}
        buckets[layer][verdict] += 1

    rows_html: list[str] = []
    ordered_layers = list(_CANONICAL_LAYERS) + [
        k for k in buckets if k not in _CANONICAL_LAYERS
    ]
    for layer in ordered_layers:
        counts = buckets[layer]
        allow_n = counts["ALLOW"]
        warn_n = counts["WARN"]
        block_n = counts["BLOCK"]
        total = allow_n + warn_n + block_n
        if total == 0:
            bars_html = '<span class="as-stack-empty"></span>'
        else:
            a_pct = (allow_n / total) * 100.0
            w_pct = (warn_n / total) * 100.0
            b_pct = (block_n / total) * 100.0
            segs = []
            if allow_n:
                segs.append(
                    f'<span class="as-stack-seg as-stack-allow" style="width:{a_pct:.2f}%" '
                    f'title="Allow: {allow_n}"></span>'
                )
            if warn_n:
                segs.append(
                    f'<span class="as-stack-seg as-stack-warn" style="width:{w_pct:.2f}%" '
                    f'title="Warn: {warn_n}"></span>'
                )
            if block_n:
                segs.append(
                    f'<span class="as-stack-seg as-stack-block" style="width:{b_pct:.2f}%" '
                    f'title="Block: {block_n}"></span>'
                )
            bars_html = "".join(segs)
        rows_html.append(
            '<div class="as-stack-row">'
            '<div class="as-stack-meta">'
            f'<span class="as-stack-label">{_esc(layer)}</span>'
            f'<span class="as-stack-counts as-mono">'
            f'<span class="as-c-allow">{allow_n}</span> / '
            f'<span class="as-c-warn">{warn_n}</span> / '
            f'<span class="as-c-block">{block_n}</span>'
            '</span>'
            '</div>'
            f'<div class="as-stack-track" role="img" aria-label="{_esc(layer)}: {allow_n} allow, {warn_n} warn, {block_n} block">'
            f'{bars_html}</div>'
            '</div>'
        )

    return (
        '<div class="as-ov-card">'
        '<div class="as-ov-card-head">'
        '<h3 class="as-ov-card-title">Decisions by layer</h3>'
        '<div class="as-ov-legend">'
        '<span><i class="as-leg-dot as-leg-allow"></i>Allow</span>'
        '<span><i class="as-leg-dot as-leg-warn"></i>Warn</span>'
        '<span><i class="as-leg-dot as-leg-block"></i>Block</span>'
        '</div>'
        '</div>'
        f'<div class="as-stack-list">{"".join(rows_html)}</div>'
        '</div>'
    )


def build_events_over_time_df(events: list[dict[str, Any]] | None) -> pd.DataFrame:
    """Build per-minute UTC counts split by verdict (Allow, Warn, Block) for gr.LinePlot."""
    cols = ["time_utc", "events", "verdict"]
    buckets: dict[str, dict[str, int]] = {}
    for event in events or []:
        if not isinstance(event, dict):
            continue
        raw_ts = event.get("timestamp")
        if not raw_ts:
            continue
        verdict = str(event.get("verdict") or "").strip().upper()
        label = {"ALLOW": "Allow", "WARN": "Warn", "BLOCK": "Block"}.get(verdict)
        if not label:
            continue
        parsed = pd.to_datetime(raw_ts, utc=True, errors="coerce")
        if pd.isna(parsed):
            continue
        bucket = parsed.floor("min").strftime("%H:%M")
        if bucket not in buckets:
            buckets[bucket] = {"Allow": 0, "Warn": 0, "Block": 0}
        buckets[bucket][label] += 1

    if not buckets:
        return pd.DataFrame(columns=cols)

    rows: list[dict[str, Any]] = []
    for bucket in sorted(buckets):
        for label in ("Allow", "Warn", "Block"):
            rows.append(
                {"time_utc": bucket, "events": buckets[bucket][label], "verdict": label}
            )
    return pd.DataFrame(rows, columns=cols)


def render_blocked_held_table(events: list[dict[str, Any]] | None) -> str:
    """Render the 'Blocked and held actions that did not run' HTML table."""
    filtered: list[dict[str, Any]] = []
    for event in events or []:
        if not isinstance(event, dict):
            continue
        verdict = str(event.get("verdict") or "").strip().upper()
        if verdict in {"BLOCK", "WARN"} and not bool(event.get("executed", False)):
            filtered.append(event)

    if not filtered:
        body = (
            '<tr><td colspan="5" class="as-table-empty">'
            'No blocked or held actions recorded yet.'
            '</td></tr>'
        )
    else:
        trs: list[str] = []
        for ev in filtered:
            ts = _esc(_format_hms(ev.get("timestamp")))
            tool = _esc(_human_tool(ev.get("tool_name") or ev.get("tool")))
            verdict = str(ev.get("verdict") or "BLOCK").strip().upper()
            reason = str(ev.get("reason") or ev.get("approval_reason") or "").strip()
            owasp = derive_owasp(reason, ev.get("owasp"))
            pill = verdict_pill(verdict, owasp)
            why = _esc(_event_why(ev))
            trs.append(
                "<tr>"
                f'<td class="as-mono as-muted-cell">{ts}</td>'
                f'<td class="as-strong-cell">{tool}</td>'
                f"<td>{pill}</td>"
                f"<td>{why}</td>"
                '<td class="as-align-right"><span class="as-exec-chip as-exec-no">No</span></td>'
                "</tr>"
            )
        body = "".join(trs)

    return (
        '<div class="as-ov-card as-table-card">'
        '<div class="as-ov-card-head">'
        '<h3 class="as-ov-card-title">Blocked and held actions that did not run</h3>'
        '</div>'
        '<div class="as-table-wrap">'
        '<table class="as-table">'
        '<thead><tr>'
        '<th>Time</th><th>Tool</th><th>Verdict</th><th>Why</th>'
        '<th class="as-align-right">Executed</th>'
        '</tr></thead>'
        f'<tbody>{body}</tbody>'
        '</table></div></div>'
    )


def render_attack_suite_table(
    rows: list[list[Any]] | None,
    last_loaded_utc: str | None = None,
) -> tuple[str, str]:
    """Render Attack suite results table HTML and the 'Last loaded HH:MM UTC.' subtitle."""
    loaded_text = last_loaded_utc or datetime.now(timezone.utc).strftime("%H:%M")
    subtitle = f'<span class="as-ov-subtitle">Last loaded {_esc(loaded_text)} UTC.</span>'

    if not rows:
        body = (
            '<tr><td colspan="4" class="as-table-empty">'
            'No attack suite results found. Run the attack suite or click Reload results.'
            '</td></tr>'
        )
    else:
        trs: list[str] = []
        for row in rows:
            cat = _esc(row[0] if len(row) > 0 else "")
            cases = row[1] if len(row) > 1 else 0
            caught_raw = row[2] if len(row) > 2 else "0"
            missed_raw = row[3] if len(row) > 3 else "0"
            try:
                missed_val = int(float(str(missed_raw)))
            except (TypeError, ValueError):
                missed_val = 0
            try:
                caught_val = int(float(str(caught_raw)))
            except (TypeError, ValueError):
                caught_val = 0
            caught_cls = "as-c-allow" if caught_val > 0 else ""
            missed_cls = "as-c-warn" if missed_val > 0 else "as-muted-cell"
            trs.append(
                "<tr>"
                f'<td class="as-strong-cell">{cat}</td>'
                f'<td class="as-align-right as-mono">{_esc(cases)}</td>'
                f'<td class="as-align-right as-mono {caught_cls}">{_esc(caught_raw)}</td>'
                f'<td class="as-align-right as-mono {missed_cls}">{_esc(missed_raw)}</td>'
                "</tr>"
            )
        body = "".join(trs)

    table_html = (
        '<div class="as-table-wrap">'
        '<table class="as-table">'
        '<thead><tr>'
        '<th>Category</th>'
        '<th class="as-align-right">Cases</th>'
        '<th class="as-align-right">Caught</th>'
        '<th class="as-align-right">Missed</th>'
        '</tr></thead>'
        f'<tbody>{body}</tbody>'
        '</table></div>'
    )
    return table_html, subtitle
