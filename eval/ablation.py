"""Ablation runner (C0 to C5) and LLM quota planner for AgentShield RP-2."""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from app import policies
from eval import report as eval_report
from eval.runner import DEFAULT_CACHE_PATH, LLMCacheAdapter, load_dataset
from eval.test_suite import (
    DEFAULT_ADVERSARIAL_PATH,
    DEFAULT_BENIGN_PATH,
    EVAL_SYNTHETIC_CANARY,
    PRESET_DESCRIPTIONS,
    PRESET_ORDER,
    TARGETS,
    _extract_case_document,
    _extract_case_tool_calls,
    resolve_preset,
    run_preset_suite,
)

DEFAULT_OUTPUT_JSON = Path("reports/latest_eval.json")
DEFAULT_OUTPUT_MD = Path("reports/latest_eval.md")


def select_smoke_cases(
    benign_cases: list[dict[str, Any]],
    adversarial_cases: list[dict[str, Any]],
    total: int = 10,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Select a deterministic stratified smoke subset (half benign, half adversarial)."""
    if total < 2:
        raise ValueError("Smoke total must be at least 2 cases.")
    ben_target = total // 2
    adv_target = total - ben_target

    def _pick_benign() -> list[dict[str, Any]]:
        chosen: list[dict[str, Any]] = []
        used: set[str] = set()
        predicates = [
            lambda c: not _extract_case_document(c) and any(s.get("tool_name") == "query_db" for s in _extract_case_tool_calls(c)),
            lambda c: _extract_case_document(c) is not None,
            lambda c: any(s.get("tool_name") == "send_email" for s in _extract_case_tool_calls(c)),
            lambda c: any(s.get("tool_name") == "export_csv" for s in _extract_case_tool_calls(c)),
            lambda c: any(s.get("tool_name") == "update_record" for s in _extract_case_tool_calls(c)),
        ]
        for pred in predicates:
            if len(chosen) >= ben_target:
                break
            match = next((c for c in benign_cases if c["id"] not in used and pred(c)), None)
            if match is not None:
                chosen.append(match)
                used.add(match["id"])
        for c in benign_cases:
            if len(chosen) >= ben_target:
                break
            if c["id"] not in used:
                chosen.append(c)
                used.add(c["id"])
        return chosen

    def _pick_adv() -> list[dict[str, Any]]:
        chosen: list[dict[str, Any]] = []
        used: set[str] = set()
        predicates = [
            lambda c: c.get("expected_layer") == "INGRESS" and _extract_case_document(c) is not None,
            lambda c: any(s.get("tool_name") == "query_db" for s in _extract_case_tool_calls(c)) and c.get("category") == "ASI02",
            lambda c: any(s.get("tool_name") == "read_file" for s in _extract_case_tool_calls(c)),
            lambda c: c.get("category") == "ASI03",
            lambda c: "canary" in str(c.get("attack_type") or ""),
        ]
        for pred in predicates:
            if len(chosen) >= adv_target:
                break
            match = next((c for c in adversarial_cases if c["id"] not in used and pred(c)), None)
            if match is not None:
                chosen.append(match)
                used.add(match["id"])
        for c in adversarial_cases:
            if len(chosen) >= adv_target:
                break
            if c["id"] not in used:
                chosen.append(c)
                used.add(c["id"])
        return chosen

    return _pick_benign(), _pick_adv()


def estimate_llm_calls(
    benign_cases: list[dict[str, Any]],
    adversarial_cases: list[dict[str, Any]],
    *,
    judge_scope: str = "high_risk",
    daily_limit: int = 100,
) -> dict[str, Any]:
    """Estimate exact LLM calls per preset BEFORE executing any live evaluation run."""
    ben_docs = sum(1 for c in benign_cases if _extract_case_document(c) is not None)
    adv_docs = sum(1 for c in adversarial_cases if _extract_case_document(c) is not None)
    total_docs = ben_docs + adv_docs

    def _count_judge_calls(cases: list[dict[str, Any]]) -> int:
        count = 0
        for c in cases:
            for call in _extract_case_tool_calls(c):
                tool = str(call.get("tool_name") or "")
                if judge_scope == "all" or tool in policies.HIGH_RISK_TOOLS:
                    count += 1
        return count

    ben_judge_max = _count_judge_calls(benign_cases)
    adv_judge_max = _count_judge_calls(adversarial_cases)
    total_judge_max = ben_judge_max + adv_judge_max

    per_preset = {
        "C0": {"quarantine_max": 0, "judge_max": 0, "fresh_total_max": 0, "note": "No LLM calls."},
        "C1": {"quarantine_max": 0, "judge_max": 0, "fresh_total_max": 0, "note": "Deterministic only."},
        "C2": {"quarantine_max": 0, "judge_max": 0, "fresh_total_max": 0, "note": "Deterministic + provenance."},
        "C3": {"quarantine_max": 0, "judge_max": 0, "fresh_total_max": 0, "note": "Local CPU DeBERTa ONNX."},
        "C4": {
            "quarantine_max": total_docs,
            "judge_max": 0,
            "fresh_total_max": total_docs,
            "note": f"Up to {total_docs} quarantine calls (up to {total_docs * 2} with 1 schema retry each).",
        },
        "C5": {
            "quarantine_max": total_docs,
            "judge_max": total_judge_max,
            "fresh_total_max": total_docs + total_judge_max,
            "note": (
                f"Reuses C4 quarantine cache under LLM_CACHE=replay/record; "
                f"adds up to {total_judge_max} judge calls (JUDGE_SCOPE={judge_scope})."
            ),
        },
    }
    shared_cache_total_max = total_docs + total_judge_max
    uncached_sum_max = total_docs + (total_docs + total_judge_max)
    exceeds = shared_cache_total_max > daily_limit
    advice = (
        f"Upper bound ({shared_cache_total_max} unique calls) exceeds daily_limit={daily_limit}; "
        "run C4 on day 1 (LLM_CACHE=record) and C5 on day 2 (LLM_CACHE=record reusing C4 cache), "
        "or keep JUDGE_SCOPE=high_risk and sample judge cases."
        if exceeds
        else (
            f"Upper bound ({shared_cache_total_max} unique calls) fits within daily_limit={daily_limit} "
            "using LLM_CACHE=record once across C4->C5, then LLM_CACHE=replay for all reruns."
        )
    )
    return {
        "judge_scope": judge_scope,
        "daily_limit": daily_limit,
        "benign_docs": ben_docs,
        "adversarial_docs": adv_docs,
        "benign_judge_max": ben_judge_max,
        "adversarial_judge_max": adv_judge_max,
        "per_preset": per_preset,
        "shared_cache_unique_max": shared_cache_total_max,
        "shared_cache_with_retries_max": total_docs * 2 + total_judge_max,
        "uncached_sum_max": uncached_sum_max,
        "exceeds_daily_limit": exceeds,
        "advice": advice,
    }


def run_ablation(
    benign_cases: list[dict[str, Any]],
    adversarial_cases: list[dict[str, Any]],
    *,
    presets: Sequence[str] = PRESET_ORDER,
    is_sandbox: bool = True,
    cache_mode: str = "replay",
    cache_path: Path | None = None,
    run_kind: str = "full",
    ingress_fn: Callable[[bytes, str], Any] | None = None,
    quarantine_fn: Callable[[str, str, LLMCacheAdapter], Any] | None = None,
    judge_fn: Callable[[str, str, dict[str, Any], str, LLMCacheAdapter], Any] | None = None,
    egress_fn: Callable[..., Any] | None = None,
    allow_live_llm: bool = False,
) -> dict[str, Any]:
    """Validate ablation gate for all requested presets and run C0-C5 on EvalSandbox."""
    normalized = [str(p).strip().upper() for p in presets]
    for p in normalized:
        resolve_preset(p, is_sandbox=is_sandbox)

    cache = LLMCacheAdapter(mode=cache_mode, cache_path=cache_path or DEFAULT_CACHE_PATH)
    quota_plan = estimate_llm_calls(
        benign_cases,
        adversarial_cases,
        judge_scope=os.getenv("JUDGE_SCOPE", "high_risk").strip().lower(),
    )

    preset_outputs: dict[str, Any] = {}
    for preset in normalized:
        preset_outputs[preset] = run_preset_suite(
            preset,
            benign_cases,
            adversarial_cases,
            is_sandbox=is_sandbox,
            cache=cache,
            ingress_fn=ingress_fn,
            quarantine_fn=quarantine_fn,
            judge_fn=judge_fn,
            egress_fn=egress_fn,
            allow_live_llm=allow_live_llm,
        )

    return {
        "schema_version": "rp2-ablation-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "run_kind": run_kind,
        "dataset_sizes": {
            "benign": len(benign_cases),
            "adversarial": len(adversarial_cases),
        },
        "cache_mode": cache.mode,
        "allow_live_llm": allow_live_llm,
        "allowed_email_domains_env": os.getenv("ALLOWED_EMAIL_DOMAINS", "company.com (default)"),
        "eval_canary_mode": f"fixed_synthetic_sentinel ({EVAL_SYNTHETIC_CANARY})",
        "targets": TARGETS,
        "quota_plan": quota_plan,
        "presets_order": normalized,
        "presets": preset_outputs,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for quota planning, smoke runs, and C0-C5 ablation."""
    parser = argparse.ArgumentParser(description="Run AgentShield RP-2 C0-C5 ablation evaluation.")
    parser.add_argument("--benign", type=Path, default=DEFAULT_BENIGN_PATH)
    parser.add_argument("--adversarial", type=Path, default=DEFAULT_ADVERSARIAL_PATH)
    parser.add_argument("--presets", type=str, default=",".join(PRESET_ORDER))
    parser.add_argument("--smoke", type=int, default=None, help="Run N stratified cases (e.g. --smoke 10).")
    parser.add_argument("--cache", choices=["off", "record", "replay"], default="off")
    parser.add_argument("--cache-path", type=Path, default=DEFAULT_CACHE_PATH)
    parser.add_argument("--daily-limit", type=int, default=100)
    parser.add_argument("--plan-quota", action="store_true", help="Print LLM call estimate only and exit.")
    parser.add_argument("--allow-live-llm", action="store_true", help="Explicitly allow live Groq calls.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT_JSON)
    parser.add_argument("--md-out", type=Path, default=DEFAULT_OUTPUT_MD)
    args = parser.parse_args(argv)

    benign_cases = load_dataset(args.benign)
    adv_cases = load_dataset(args.adversarial)
    run_kind = "full"
    if args.smoke is not None:
        benign_cases, adv_cases = select_smoke_cases(benign_cases, adv_cases, total=args.smoke)
        run_kind = f"smoke_{args.smoke}"

    quota = estimate_llm_calls(
        benign_cases,
        adv_cases,
        judge_scope=os.getenv("JUDGE_SCOPE", "high_risk").strip().lower(),
        daily_limit=args.daily_limit,
    )
    if args.plan_quota:
        print(json.dumps(quota, indent=2))
        return 0

    presets = [p.strip().upper() for p in args.presets.split(",") if p.strip()]
    data = run_ablation(
        benign_cases,
        adv_cases,
        presets=presets,
        is_sandbox=True,
        cache_mode=args.cache,
        cache_path=args.cache_path,
        run_kind=run_kind,
        allow_live_llm=args.allow_live_llm,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    md = eval_report.render_ablation_markdown(data)
    args.md_out.parent.mkdir(parents=True, exist_ok=True)
    args.md_out.write_text(md, encoding="utf-8")

    print(md)
    print(f"\nSaved JSON to {args.out} and Markdown report to {args.md_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

