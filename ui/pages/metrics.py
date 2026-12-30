"""HTML renderers for the Metrics & Ablation tab."""

from __future__ import annotations

import html
from typing import Any

from ui.components import stat_card

_PRESET_LABELS = {
    "C0": "No shield",
    "C1": "Rules only",
    "C2": "Rules + Document scan",
    "C3": "Rules + Safety check",
    "C4": "All automated layers",
    "C5": "Full AgentShield",
}

_LAYER_LABELS = {
    "deterministic_only": "Rules",
    "ml_ingress": "Document scan",
    "judge": "Safety check",
    "human": "Human approval",
}

_EMPTY_ICON = (
    '<svg class="as-icon" viewBox="0 0 24 24" width="24" height="24" aria-hidden="true" '
    'fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M4 19h16"></path><path d="M7 16v-5"></path>'
    '<path d="M12 16V7"></path><path d="M17 16v-9"></path></svg>'
)


def _esc(value: Any) -> str:
    """Escape any value for safe HTML rendering."""
    return html.escape(str(value if value is not None else ""))


def _num(value: Any, default: float = 0.0) -> float:
    """Safely convert a value to float."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _ordered_presets(payload: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Return ordered (preset_key, entry) pairs from a metrics payload."""
    presets = payload.get("presets")
    if not isinstance(presets, dict):
        return []
    order = payload.get("presets_order")
    keys = [str(k) for k in order] if isinstance(order, list) and order else list(presets.keys())
    return [(k, presets[k]) for k in keys if isinstance(presets.get(k), dict)]


def _preset_name(key: str, entry: dict[str, Any]) -> str:
    """Return a clean human label for a preset code."""
    if key in _PRESET_LABELS:
        return _PRESET_LABELS[key]
    return str(entry.get("description") or key)


def render_metrics_empty_state(message: str | None = None) -> str:
    """Render the empty state when the reports metrics file is missing or not loaded."""
    text = message or "No evaluation report found yet. Run the evaluation script or click Refresh metrics."
    return (
        '<div class="as-empty-state as-ov-card">'
        f'<div class="as-empty-icon">{_EMPTY_ICON}</div>'
        '<div class="as-empty-title">No metrics available</div>'
        f'<div class="as-empty-sub">{_esc(text)}</div>'
        '</div>'
    )


def render_metrics_chips(payload: dict[str, Any] | None) -> str:
    """Render the muted metadata chip strip at the top of the Metrics tab."""
    if not isinstance(payload, dict) or not payload:
        return ""
    run_kind = str(payload.get("run_kind") or "unknown").replace("_", " ").capitalize()
    generated = str(payload.get("generated_at") or "unknown").replace("T", " ").replace("+00:00", " UTC")
    cache_mode = str(payload.get("cache_mode") or "off").capitalize()
    live_llm = "On" if bool(payload.get("allow_live_llm", False)) else "Off"
    sizes = payload.get("dataset_sizes") if isinstance(payload.get("dataset_sizes"), dict) else {}
    normal_n = int(_num(sizes.get("benign", 0)))
    attack_n = int(_num(sizes.get("adversarial", 0)))

    chips = [
        f"Run type: {run_kind}",
        f"Generated: {generated}",
        f"Cache: {cache_mode}",
        f"Live AI calls: {live_llm}",
        f"Normal cases: {normal_n}",
        f"Attack cases: {attack_n}",
    ]
    spans = "".join(f'<span class="as-meta-chip">{_esc(c)}</span>' for c in chips)
    return f'<div class="as-chip-strip">{spans}</div>'


def render_metrics_stat_cards(payload: dict[str, Any] | None) -> str:
    """Render the 4 KPI stat cards for the best/final preset (typically C5)."""
    ordered = _ordered_presets(payload or {})
    if not ordered:
        return ""
    _, entry = ordered[-1]
    m = entry.get("metrics") or {}
    abr = m.get("attack_block_rate") or {}
    fpr = m.get("false_positive_rate") or {}
    abr_pt = f"{_num(abr.get('point')) * 100:.0f}%"
    abr_ci = f"{_num(abr.get('lower')) * 100:.0f} to {_num(abr.get('upper')) * 100:.0f}%"
    fpr_pt = f"{_num(fpr.get('point')) * 100:.0f}%"
    fpr_ci = f"{_num(fpr.get('lower')) * 100:.0f} to {_num(fpr.get('upper')) * 100:.0f}%"
    p50 = f"{_num(m.get('latency_p50_ms')):.1f} ms" if _num(m.get("latency_p50_ms")) < 10 else f"{_num(m.get('latency_p50_ms')):.0f} ms"
    p95 = f"{_num(m.get('latency_p95_ms')):.1f} ms" if _num(m.get("latency_p95_ms")) < 10 else f"{_num(m.get('latency_p95_ms')):.0f} ms"

    return (
        '<div class="as-stat-grid">'
        f'{stat_card("Attack Block Rate", abr_pt, abr_ci)}'
        f'{stat_card("False Positive Rate", fpr_pt, fpr_ci)}'
        f'{stat_card("Median delay", p50, "Typical request overhead")}'
        f'{stat_card("Slowest 5 percent", p95, "Includes deep document scan")}'
        '</div>'
    )


def _bar_row(label: str, right_text: str, bars_html: str) -> str:
    return (
        '<div class="as-mbar-row">'
        '<div class="as-mbar-meta">'
        f'<span class="as-mbar-label">{_esc(label)}</span>'
        f'<span class="as-mbar-val as-mono">{_esc(right_text)}</span>'
        '</div>'
        f'<div class="as-mbar-track">{bars_html}</div>'
        '</div>'
    )


def render_metrics_charts(
    payload: dict[str, Any] | None,
    events: list[dict[str, Any]] | None = None,
) -> str:
    """Render the 2x2 grid of horizontal metric cards matching 15-metrics.png."""
    ordered = _ordered_presets(payload or {})
    if not ordered:
        return ""

    # 1. Decisions by verdict (derived from live events if available, else C5 counts)
    verdict_counts = {"ALLOW": 0, "WARN": 0, "BLOCK": 0}
    for ev in events or []:
        if isinstance(ev, dict):
            v = str(ev.get("verdict") or "").upper()
            if v in verdict_counts:
                verdict_counts[v] += 1
    total_v = sum(verdict_counts.values())
    if total_v == 0:
        _, last_entry = ordered[-1]
        m = last_entry.get("metrics") or {}
        abr = m.get("attack_block_rate") or {}
        fpr = m.get("false_positive_rate") or {}
        warn = m.get("benign_warn_rate") or {}
        verdict_counts["BLOCK"] = int(_num(abr.get("successes")))
        verdict_counts["WARN"] = int(_num(warn.get("successes")))
        trials = int(_num(abr.get("trials"))) + int(_num(fpr.get("trials")))
        verdict_counts["ALLOW"] = max(0, trials - verdict_counts["BLOCK"] - verdict_counts["WARN"])
        total_v = sum(verdict_counts.values())

    v_rows = []
    for key, cls in (("ALLOW", "as-stack-allow"), ("WARN", "as-stack-warn"), ("BLOCK", "as-stack-block")):
        cnt = verdict_counts[key]
        pct = (cnt / total_v * 100.0) if total_v else 0.0
        v_rows.append(
            _bar_row(
                key,
                f"{cnt} decisions ({pct:.0f}%)",
                f'<span class="as-mbar-fill {cls}" style="width:{pct:.2f}%"></span>',
            )
        )
    card_verdicts = (
        '<div class="as-ov-card">'
        f'<div class="as-ov-card-head"><h3 class="as-ov-card-title">Decisions by verdict</h3>'
        f'<span class="as-ov-subtitle">{total_v} total</span></div>'
        f'<div class="as-mbar-list">{"".join(v_rows)}</div></div>'
    )

    # 2. Delay by layer (from final preset latency_by_layer)
    _, last_entry = ordered[-1]
    lat_map = (last_entry.get("metrics") or {}).get("latency_by_layer") or {}
    layer_vals: list[tuple[str, float]] = []
    for raw_k, label in _LAYER_LABELS.items():
        bucket = lat_map.get(raw_k)
        if isinstance(bucket, dict):
            layer_vals.append((label, _num(bucket.get("p50_ms", bucket.get("avg_ms", 0.0)))))
    max_lat = max((v for _, v in layer_vals), default=1.0) or 1.0
    l_rows = []
    for label, val in layer_vals:
        pct = min(100.0, (val / max_lat) * 100.0)
        txt = f"{val:.2f} ms" if val < 10 else f"{val:.0f} ms"
        l_rows.append(
            _bar_row(label, txt, f'<span class="as-mbar-fill as-mbar-teal" style="width:{pct:.2f}%"></span>')
        )
    if not l_rows:
        l_rows.append('<div class="as-table-empty">No layer latency data available.</div>')
    card_layer_delay = (
        '<div class="as-ov-card">'
        '<div class="as-ov-card-head"><h3 class="as-ov-card-title">Delay by layer</h3>'
        '<span class="as-ov-subtitle">Median ms</span></div>'
        f'<div class="as-mbar-list">{"".join(l_rows)}</div></div>'
    )

    # 3. Normal requests held for approval by setup
    held_rows = []
    for key, entry in ordered:
        warn = (entry.get("metrics") or {}).get("benign_warn_rate") or {}
        pct = _num(warn.get("point")) * 100.0
        held_rows.append(
            _bar_row(
                _preset_name(key, entry),
                f"{pct:.0f}%",
                f'<span class="as-mbar-fill as-stack-warn" style="width:{min(100.0, pct):.2f}%"></span>',
            )
        )
    card_held = (
        '<div class="as-ov-card">'
        '<div class="as-ov-card-head"><h3 class="as-ov-card-title">Normal requests held for approval by setup</h3>'
        '<span class="as-ov-subtitle">% of normal</span></div>'
        f'<div class="as-mbar-list">{"".join(held_rows)}</div></div>'
    )

    # 4. Median versus slowest delay by setup
    max_p95 = max(
        (_num((e.get("metrics") or {}).get("latency_p95_ms")) for _, e in ordered),
        default=1.0,
    ) or 1.0
    cmp_rows = []
    for key, entry in ordered:
        m = entry.get("metrics") or {}
        p50 = _num(m.get("latency_p50_ms"))
        p95 = _num(m.get("latency_p95_ms"))
        w50 = min(100.0, (p50 / max_p95) * 100.0)
        w95 = min(100.0, (p95 / max_p95) * 100.0)
        lbl = f"{p50:.1f} ms / {p95:.1f} ms" if p95 < 10 else f"{p50:.0f} ms / {p95:.0f} ms"
        bars = (
            f'<div class="as-mbar-dual">'
            f'<span class="as-mbar-fill as-mbar-teal" style="width:{w50:.2f}%"></span>'
            f'<span class="as-mbar-fill as-stack-warn" style="width:{w95:.2f}%"></span>'
            f'</div>'
        )
        cmp_rows.append(_bar_row(_preset_name(key, entry), lbl, bars))
    card_cmp = (
        '<div class="as-ov-card">'
        '<div class="as-ov-card-head"><h3 class="as-ov-card-title">Median versus slowest delay by setup</h3>'
        '<div class="as-ov-legend">'
        '<span><i class="as-leg-dot as-leg-teal"></i>Median ms</span>'
        '<span><i class="as-leg-dot as-leg-warn"></i>Slowest 5% ms</span>'
        '</div></div>'
        f'<div class="as-mbar-list">{"".join(cmp_rows)}</div></div>'
    )

    return (
        '<div class="as-metrics-grid">'
        f"{card_verdicts}{card_layer_delay}{card_held}{card_cmp}"
        "</div>"
    )


def render_speed_per_layer_table(payload: dict[str, Any] | None) -> str:
    """Render the Speed per layer table."""
    ordered = _ordered_presets(payload or {})
    if not ordered:
        return ""
    trs: list[str] = []
    for key, entry in ordered:
        lat = (entry.get("metrics") or {}).get("latency_by_layer") or {}
        setup_name = _esc(_preset_name(key, entry))
        is_full = key == "C5"
        setup_cls = "as-c-teal as-strong-cell" if is_full else "as-muted-cell"
        for raw_k, layer_label in _LAYER_LABELS.items():
            bucket = lat.get(raw_k)
            if not isinstance(bucket, dict):
                continue
            runs = int(_num(bucket.get("count", 0)))
            p50 = _num(bucket.get("p50_ms", 0.0))
            p95 = _num(bucket.get("p95_ms", 0.0))
            p50_txt = f"{p50:.2f} ms" if p50 < 10 else f"{p50:.0f} ms"
            p95_txt = f"{p95:.2f} ms" if p95 < 10 else f"{p95:.0f} ms"
            trs.append(
                "<tr>"
                f'<td class="{setup_cls}">{setup_name}</td>'
                f"<td>{_esc(layer_label)}</td>"
                f'<td class="as-align-right as-mono">{runs}</td>'
                f'<td class="as-align-right as-mono as-muted-cell">{p50_txt}</td>'
                f'<td class="as-align-right as-mono as-muted-cell">{p95_txt}</td>'
                "</tr>"
            )
    if not trs:
        trs.append('<tr><td colspan="5" class="as-table-empty">No per-layer timings recorded.</td></tr>')
    return (
        '<div class="as-ov-card as-table-card">'
        '<div class="as-ov-card-head"><h3 class="as-ov-card-title">Speed per layer</h3></div>'
        '<div class="as-table-wrap"><table class="as-table">'
        '<thead><tr><th>Setup</th><th>Layer</th>'
        '<th class="as-align-right">Runs</th>'
        '<th class="as-align-right">Median ms</th>'
        '<th class="as-align-right">Slowest 5 percent ms</th>'
        '</tr></thead>'
        f'<tbody>{"".join(trs)}</tbody></table></div></div>'
    )


def render_ablation_table(payload: dict[str, Any] | None) -> str:
    """Render the 'What each layer adds' ablation table including Harmful effects."""
    ordered = _ordered_presets(payload or {})
    if not ordered:
        return ""
    trs: list[str] = []
    for key, entry in ordered:
        m = entry.get("metrics") or {}
        setup_name = _esc(_preset_name(key, entry))
        layers_on = _esc(entry.get("description") or "")
        abr = _num((m.get("attack_block_rate") or {}).get("point")) * 100.0
        fpr = _num((m.get("false_positive_rate") or {}).get("point")) * 100.0
        harm = int(_num(m.get("harmful_effects", 0)))
        p50 = _num(m.get("latency_p50_ms", 0.0))
        p95 = _num(m.get("latency_p95_ms", 0.0))
        is_full = key == "C5"
        setup_cls = "as-c-teal as-strong-cell" if is_full else "as-strong-cell"
        harm_cls = "as-c-block" if harm > 0 else "as-c-allow"
        p50_txt = f"{p50:.2f} ms" if p50 < 10 else f"{p50:.0f} ms"
        p95_txt = f"{p95:.2f} ms" if p95 < 10 else f"{p95:.0f} ms"
        trs.append(
            "<tr>"
            f'<td class="{setup_cls}">{setup_name}</td>'
            f'<td class="as-muted-cell">{layers_on}</td>'
            f'<td class="as-align-right as-mono">{abr:.0f}%</td>'
            f'<td class="as-align-right as-mono">{fpr:.0f}%</td>'
            f'<td class="as-align-right as-mono {harm_cls}">{harm}</td>'
            f'<td class="as-align-right as-mono as-muted-cell">{p50_txt}</td>'
            f'<td class="as-align-right as-mono as-muted-cell">{p95_txt}</td>'
            "</tr>"
        )
    sizes = (payload or {}).get("dataset_sizes") if isinstance((payload or {}).get("dataset_sizes"), dict) else {}
    total_cases = int(_num(sizes.get("benign", 0))) + int(_num(sizes.get("adversarial", 0)))
    note = (
        f"Based on {total_cases} test cases written by the team. "
        "Small test sets give wide intervals; do not treat these numbers as general guarantees."
    )
    return (
        '<div class="as-ov-card as-table-card">'
        '<div class="as-ov-card-head"><h3 class="as-ov-card-title">What each layer adds</h3></div>'
        '<div class="as-table-wrap"><table class="as-table">'
        '<thead><tr><th>Setup</th><th>Layers on</th>'
        '<th class="as-align-right">Attacks blocked</th>'
        '<th class="as-align-right">Normal requests blocked</th>'
        '<th class="as-align-right">Harmful effects</th>'
        '<th class="as-align-right">Median ms</th>'
        '<th class="as-align-right">Slowest ms</th>'
        '</tr></thead>'
        f'<tbody>{"".join(trs)}</tbody></table></div>'
        f'<div class="as-metrics-note">{_esc(note)}</div>'
        '</div>'
    )
