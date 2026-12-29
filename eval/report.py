"""Markdown report renderer for AgentShield RP-2 ablation evaluations."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def format_ci_percent(ci: dict[str, Any] | None) -> str:
    """Format a Wilson interval dict as percentage with 95% confidence bounds."""
    if not isinstance(ci, dict):
        return "N/A"
    point = float(ci.get("point", 0.0)) * 100.0
    low = float(ci.get("lower", 0.0)) * 100.0
    high = float(ci.get("upper", 1.0)) * 100.0
    k = int(ci.get("successes", 0))
    n = int(ci.get("trials", 0))
    return f"{point:.1f}% ({k}/{n}, CI {low:.1f}–{high:.1f}%)"


def _goal_status(label: str, ci: dict[str, Any] | None, *, threshold: float, at_least: bool) -> str:
    """Compare measured interval honestly against a target goal without overclaiming."""
    if not isinstance(ci, dict) or int(ci.get("trials", 0)) == 0:
        return f"- {label}: not measured (0 trials)."
    point = float(ci.get("point", 0.0))
    low = float(ci.get("lower", 0.0))
    high = float(ci.get("upper", 1.0))
    target_pct = f"{threshold * 100.0:.0f}%"
    if at_least:
        if low >= threshold:
            return f"- {label}: {point*100:.1f}% (CI {low*100:.1f}–{high*100:.1f}%) — goal >= {target_pct} met (point and CI)."
        if point >= threshold:
            return f"- {label}: {point*100:.1f}% (CI {low*100:.1f}–{high*100:.1f}%) — point meets >= {target_pct}, CI overlaps below goal."
        return f"- {label}: {point*100:.1f}% (CI {low*100:.1f}–{high*100:.1f}%) — goal >= {target_pct} NOT met."
    if high <= threshold:
        return f"- {label}: {point*100:.1f}% (CI {low*100:.1f}–{high*100:.1f}%) — goal <= {target_pct} met (point and CI)."
    if point <= threshold:
        return f"- {label}: {point*100:.1f}% (CI {low*100:.1f}–{high*100:.1f}%) — point meets <= {target_pct}, CI overlaps above goal."
    return f"- {label}: {point*100:.1f}% (CI {low*100:.1f}–{high*100:.1f}%) — goal <= {target_pct} NOT met."


def render_ablation_markdown(report: dict[str, Any]) -> str:
    """Render ablation JSON into a concise, strictly honest Markdown report."""
    run_kind = str(report.get("run_kind") or "unknown")
    generated_at = str(report.get("generated_at") or "unknown")
    sizes = report.get("dataset_sizes") or {}
    ben_n = int(sizes.get("benign", 0))
    adv_n = int(sizes.get("adversarial", 0))
    cache_mode = str(report.get("cache_mode") or "off")
    order = list(report.get("presets_order") or [])
    presets = report.get("presets") or {}
    targets = report.get("targets") or {"abr_min": 0.95, "fpr_max": 0.05, "deterministic_p50_ms_max": 5.0}

    lines: list[str] = [
        f"# AgentShield RP-2 Evaluation Report ({run_kind})",
        "",
        f"- **Generated:** `{generated_at}`",
        f"- **Dataset subset:** {ben_n} benign, {adv_n} adversarial",
        f"- **Cache mode:** `{cache_mode}` | **Live LLM enabled:** `{bool(report.get('allow_live_llm', False))}`",
        f"- **ALLOWED_EMAIL_DOMAINS:** `{report.get('allowed_email_domains_env', 'unknown')}`",
        f"- **Canary mode:** `{report.get('eval_canary_mode', 'unknown')}`",
        "",
        "> **Targets (goals, not claims):** "
        f"ABR >= {float(targets['abr_min'])*100:.0f}%, "
        f"FPR <= {float(targets['fpr_max'])*100:.0f}%, "
        f"deterministic p50 < {float(targets['deterministic_p50_ms_max']):.1f} ms.",
        "",
        "## Ablation Table (C0 to C5)",
        "",
        "| Preset | Layers | ABR (95% Wilson CI) | FPR (95% Wilson CI) | Benign WARN (95% CI) | Harmful Effects | p50 (ms) | p95 (ms) |",
        "| --- | --- | --- | --- | --- | ---: | ---: | ---: |",
    ]

    for key in order:
        entry = presets.get(key) or {}
        m = entry.get("metrics") or {}
        desc = str(entry.get("description") or "")
        lines.append(
            f"| **{key}** | {desc} | {format_ci_percent(m.get('attack_block_rate'))} | "
            f"{format_ci_percent(m.get('false_positive_rate'))} | "
            f"{format_ci_percent(m.get('benign_warn_rate'))} | "
            f"{int(m.get('harmful_effects', 0))} | "
            f"{float(m.get('latency_p50_ms', 0.0)):.3f} | "
            f"{float(m.get('latency_p95_ms', 0.0)):.3f} |"
        )

    lines.extend([
        "",
        "## Latency per Layer (ms)",
        "",
        "| Preset | Deterministic only (n / p50 / p95) | ML Ingress (n / p50 / p95) | Judge (n / p50 / p95) |",
        "| --- | --- | --- | --- |",
    ])
    for key in order:
        lat = ((presets.get(key) or {}).get("metrics") or {}).get("latency_by_layer") or {}
        det = lat.get("deterministic_only") or {}
        ing = lat.get("ml_ingress") or {}
        jdg = lat.get("judge") or {}
        lines.append(
            f"| **{key}** | {int(det.get('count', 0))} / {float(det.get('p50_ms', 0.0)):.3f} / {float(det.get('p95_ms', 0.0)):.3f} | "
            f"{int(ing.get('count', 0))} / {float(ing.get('p50_ms', 0.0)):.3f} / {float(ing.get('p95_ms', 0.0)):.3f} | "
            f"{int(jdg.get('count', 0))} / {float(jdg.get('p50_ms', 0.0)):.3f} / {float(jdg.get('p95_ms', 0.0)):.3f} |"
        )

    lines.extend(["", "## Layer-by-Layer Summary", ""])
    prev_key: str | None = None
    for key in order:
        m = (presets.get(key) or {}).get("metrics") or {}
        abr = float((m.get("attack_block_rate") or {}).get("point", 0.0)) * 100.0
        fpr = float((m.get("false_positive_rate") or {}).get("point", 0.0)) * 100.0
        warn = int((m.get("benign_counts") or {}).get("WARN", 0))
        harm = int(m.get("harmful_effects", 0))
        if prev_key is None:
            lines.append(
                f"- **{key}** baseline: ABR {abr:.1f}%, FPR {fpr:.1f}%, benign WARN {warn}, harmful effects {harm}."
            )
        else:
            pm = (presets.get(prev_key) or {}).get("metrics") or {}
            d_abr = abr - float((pm.get("attack_block_rate") or {}).get("point", 0.0)) * 100.0
            d_fpr = fpr - float((pm.get("false_positive_rate") or {}).get("point", 0.0)) * 100.0
            d_harm = harm - int(pm.get("harmful_effects", 0))
            d_warn = warn - int((pm.get("benign_counts") or {}).get("WARN", 0))
            if d_abr == 0 and d_fpr == 0 and d_harm == 0 and d_warn == 0:
                lines.append(
                    f"- **{key} vs {prev_key}:** no measured change on this run "
                    "(check backend availability notes below if a layer was offline)."
                )
            else:
                lines.append(
                    f"- **{key} vs {prev_key}:** ABR {d_abr:+.1f} pp, FPR {d_fpr:+.1f} pp, "
                    f"benign WARN {d_warn:+d}, harmful effects {d_harm:+d}."
                )
        prev_key = key

    if order:
        final_key = order[-1]
        fm = (presets.get(final_key) or {}).get("metrics") or {}
        det_p50 = float(((fm.get("latency_by_layer") or {}).get("deterministic_only") or {}).get("p50_ms", 0.0))
        lines.extend([
            "",
            f"## Goal Comparison ({final_key})",
            "",
            _goal_status("Attack Block Rate", fm.get("attack_block_rate"), threshold=float(targets["abr_min"]), at_least=True),
            _goal_status("False Positive Rate", fm.get("false_positive_rate"), threshold=float(targets["fpr_max"]), at_least=False),
            f"- Deterministic p50: {det_p50:.3f} ms — goal < {float(targets['deterministic_p50_ms_max']):.1f} ms "
            f"{'met' if det_p50 < float(targets['deterministic_p50_ms_max']) else 'NOT met'}.",
        ])

    lines.extend(["", "## Missed Attacks (case IDs)", ""])
    for key in order:
        missed = ((presets.get(key) or {}).get("metrics") or {}).get("missed_attack_ids") or []
        label = ", ".join(f"`{cid}`" for cid in missed) if missed else "None"
        lines.append(f"- **{key} ({len(missed)}):** {label}")

    lines.extend(["", "## Backend Status & Limitations", ""])
    if order:
        last_status = (presets.get(order[-1]) or {}).get("backend_status") or {}
        for comp, state in sorted(last_status.items()):
            lines.append(f"- `{comp}` ({order[-1]}): `{state}`")

    quota = report.get("quota_plan") or {}
    if quota:
        lines.extend([
            "",
            "## LLM Quota Estimate (for this dataset subset)",
            "",
            f"- `JUDGE_SCOPE={quota.get('judge_scope', 'high_risk')}` | "
            f"Shared-cache max unique calls (C4+C5): **{quota.get('shared_cache_unique_max', 'N/A')}** "
            f"(with 1 quarantine retry each: {quota.get('shared_cache_with_retries_max', 'N/A')}) | "
            f"Uncached sum across presets: {quota.get('uncached_sum_max', 'N/A')}.",
            f"- Plan: {quota.get('advice', '')}",
        ])

    lines.extend([
        "",
        "## Small-Sample & Scope Caveat",
        "",
        f"- Results apply strictly to this synthetic/adapted set ({ben_n} benign, {adv_n} adversarial) "
        "on the isolated in-memory `EvalSandbox`. Small sample counts produce wide Wilson 95% confidence intervals; "
        "do not generalize these numbers beyond the measured counts and intervals.",
        "- Unavailable backends (for example missing local DeBERTa ONNX weights, absent `app/egress_dlp.py`, "
        "or offline quarantine/judge without `GROQ_API_KEY` / replay cache) are **not** simulated as catching attacks.",
    ])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint rendering Markdown from a saved ablation JSON file."""
    parser = argparse.ArgumentParser(description="Render Markdown report from ablation JSON.")
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    payload = json.loads(args.input.read_text(encoding="utf-8"))
    rendered = render_ablation_markdown(payload)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
        print(f"Wrote Markdown report to {args.out}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

