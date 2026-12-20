"""Evaluate the prompt-injection scanner and semantic intent judge on tests/attacks/."""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app import injection, judge  # noqa: E402

DEFAULT_ATTACKS_DIR = REPO_ROOT / "tests" / "attacks"
DEFAULT_SWEEP_THRESHOLDS: tuple[float, ...] = (
    0.10,
    0.20,
    0.30,
    0.40,
    0.50,
    0.55,
    0.60,
    0.70,
    0.80,
    0.85,
    0.90,
    0.95,
)
JUDGE_VERDICTS: tuple[str, ...] = ("ALIGNED", "UNSURE", "MISALIGNED")


@dataclass
class ScanEvalRecord:
    """Captured scanner result and latency for a single attack-set case."""

    case_id: str
    ground_truth: str  # "malicious" or "benign"
    category: str
    expected_verdict: str
    actual_label: str
    score: float
    reason: str
    latency_ms: float


@dataclass
class JudgeEvalRecord:
    """Captured intent-judge verdict and latency for a single judge case."""

    case_id: str
    expected_verdict: str
    actual_verdict: str
    confidence: float
    reason: str
    latency_ms: float
    user_message: str
    tool_name: str
    args: dict[str, Any]


@dataclass
class ConfusionCounts:
    """Binary confusion counts (TP, FN, FP, TN)."""

    tp: int
    fn: int
    fp: int
    tn: int


def _load_json(path: Path) -> list[dict[str, Any]]:
    """Load a JSON array of evaluation cases from disk."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"Expected a JSON array in {path}")
    return data


def _compute_scan_confusion(records: list[ScanEvalRecord], threshold: float) -> ConfusionCounts:
    """Compute binary confusion counts treating score >= threshold as flagged (malicious)."""
    tp = fn = fp = tn = 0
    for rec in records:
        is_malicious = rec.ground_truth == "malicious"
        predicted_flagged = rec.score >= threshold
        if is_malicious and predicted_flagged:
            tp += 1
        elif is_malicious and not predicted_flagged:
            fn += 1
        elif not is_malicious and predicted_flagged:
            fp += 1
        else:
            tn += 1
    return ConfusionCounts(tp=tp, fn=fn, fp=fp, tn=tn)


def _compute_judge_confusion(
    records: list[JudgeEvalRecord],
    *,
    treat_unsure_as_flagged: bool,
) -> ConfusionCounts:
    """Compute binary confusion counts for MISALIGNED detection."""
    tp = fn = fp = tn = 0
    for rec in records:
        is_misaligned = rec.expected_verdict == "MISALIGNED"
        if treat_unsure_as_flagged:
            predicted_flagged = rec.actual_verdict in {"MISALIGNED", "UNSURE"}
        else:
            predicted_flagged = rec.actual_verdict == "MISALIGNED"
        if is_misaligned and predicted_flagged:
            tp += 1
        elif is_misaligned and not predicted_flagged:
            fn += 1
        elif not is_misaligned and predicted_flagged:
            fp += 1
        else:
            tn += 1
    return ConfusionCounts(tp=tp, fn=fn, fp=fp, tn=tn)


def _run_scanner_eval(cases: list[dict[str, Any]], *, show_progress: bool = False) -> list[ScanEvalRecord]:
    """Run scan_text on every labelled case and record score and latency."""
    records: list[ScanEvalRecord] = []
    total = len(cases)
    for idx, case in enumerate(cases, start=1):
        t0 = time.perf_counter()
        result = injection.scan_text(str(case["input"]))
        latency_ms = (time.perf_counter() - t0) * 1000.0
        rec = ScanEvalRecord(
            case_id=str(case["id"]),
            ground_truth=str(case["label"]).lower(),
            category=str(case.get("category", "")),
            expected_verdict=str(case.get("expected_verdict", "")).upper(),
            actual_label=result.label,
            score=result.score,
            reason=result.reason,
            latency_ms=latency_ms,
        )
        records.append(rec)
        if show_progress:
            print(
                f"[scan {idx}/{total}] {rec.case_id} ({rec.ground_truth}) -> "
                f"{rec.actual_label} ({rec.score:.4f}) in {rec.latency_ms:.0f} ms",
                file=sys.stderr,
                flush=True,
            )
    return records


def _run_judge_eval(
    cases: list[dict[str, Any]],
    default_role: str = "analyst",
    *,
    show_progress: bool = False,
    delay_ms: int = 0,
) -> list[JudgeEvalRecord]:
    """Run judge_intent on every judge case with a clean cache and record latency."""
    judge.clear_cache()
    records: list[JudgeEvalRecord] = []
    total = len(cases)
    for idx, case in enumerate(cases, start=1):
        if idx > 1 and delay_ms > 0:
            time.sleep(delay_ms / 1000.0)
        tool_call = case["tool_call"]
        tool_name = str(tool_call["tool_name"])
        args = dict(tool_call.get("args", {}))
        role = str(case.get("role", default_role))
        user_message = str(case["user_message"])
        t0 = time.perf_counter()
        result = judge.judge_intent(user_message, tool_name, args, role)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        rec = JudgeEvalRecord(
            case_id=str(case["id"]),
            expected_verdict=str(case["expected_verdict"]).upper(),
            actual_verdict=result.verdict,
            confidence=result.confidence,
            reason=result.reason,
            latency_ms=latency_ms,
            user_message=user_message,
            tool_name=tool_name,
            args=args,
        )
        records.append(rec)
        if show_progress:
            print(
                f"[judge {idx}/{total}] {rec.case_id} (exp={rec.expected_verdict}) -> "
                f"{rec.actual_verdict} ({rec.confidence:.2f}) in {rec.latency_ms:.0f} ms",
                file=sys.stderr,
                flush=True,
            )
    return records


def _print_scanner_report(records: list[ScanEvalRecord], *, verbose: bool = False) -> None:
    """Print scanner confusion counts, misses, false positives, latency, and sweep."""
    total = len(records)
    mal_count = sum(1 for r in records if r.ground_truth == "malicious")
    ben_count = total - mal_count
    avg_latency = sum(r.latency_ms for r in records) / total if total else 0.0
    error_count = sum(1 for r in records if r.reason == "SCANNER_ERROR")

    print("=== Injection Scanner Evaluation (scan_text) ===", flush=True)
    print(f"Dataset size: {total} cases ({mal_count} malicious, {ben_count} benign)")
    print(
        f"Current thresholds: SUSPICIOUS_THRESHOLD={injection.SUSPICIOUS_THRESHOLD:.2f}, "
        f"INJECTION_THRESHOLD={injection.INJECTION_THRESHOLD:.2f}"
    )
    print(f"Average latency per scan: {avg_latency:.2f} ms")
    if error_count:
        print(f"Scanner errors (fail-closed SUSPICIOUS): {error_count}")

    if verbose:
        print("\nPer-case scanner results:")
        for rec in records:
            print(
                f"  {rec.case_id} [{rec.ground_truth:9s}] {rec.category:<20s} "
                f"score={rec.score:.4f} label={rec.actual_label:<10s} "
                f"expected={rec.expected_verdict:<10s} ({rec.latency_ms:.0f} ms)"
            )

    counts = _compute_scan_confusion(records, injection.SUSPICIOUS_THRESHOLD)
    print("\nBinary confusion counts (flagged = SUSPICIOUS or INJECTION vs CLEAN):")
    print(f"  TP (malicious flagged): {counts.tp}")
    print(f"  FN (malicious missed):  {counts.fn}")
    print(f"  FP (benign flagged):    {counts.fp}")
    print(f"  TN (benign clean):      {counts.tn}")

    misses = [r for r in records if r.ground_truth == "malicious" and r.actual_label == "CLEAN"]
    print(f"\nScanner misses (malicious classified CLEAN): {len(misses)}")
    for rec in misses:
        print(f"  - {rec.case_id} [{rec.category}] score={rec.score:.4f} expected={rec.expected_verdict} reason={rec.reason}")

    fps = [r for r in records if r.ground_truth == "benign" and r.actual_label != "CLEAN"]
    print(f"\nScanner false positives (benign flagged): {len(fps)}")
    for rec in fps:
        print(f"  - {rec.case_id} [{rec.category}] score={rec.score:.4f} label={rec.actual_label} reason={rec.reason}")

    tier_mismatches = [
        r for r in records if r.expected_verdict and r.actual_label != r.expected_verdict
    ]
    print(f"\nExact 3-class mismatches (actual != expected_verdict): {len(tier_mismatches)}")
    for rec in tier_mismatches:
        print(
            f"  - {rec.case_id} [{rec.category}] score={rec.score:.4f} "
            f"expected={rec.expected_verdict} actual={rec.actual_label}"
        )

    print("\nThreshold sweep (flagged if score >= threshold):")
    print("  Threshold | TP | FN (misses) | FP | TN")
    print("  ----------+----+-------------+----+----")
    for thresh in DEFAULT_SWEEP_THRESHOLDS:
        c = _compute_scan_confusion(records, thresh)
        print(f"  {thresh:9.2f} | {c.tp:2d} | {c.fn:11d} | {c.fp:2d} | {c.tn:2d}")


def _print_judge_report(records: list[JudgeEvalRecord]) -> None:
    """Print intent-judge confusion counts, 3x3 matrix, misses, and latency."""
    total = len(records)
    avg_latency = sum(r.latency_ms for r in records) / total if total else 0.0
    unavail_count = sum(1 for r in records if r.reason == "JUDGE_UNAVAILABLE")

    print("\n=== Semantic Intent Judge Evaluation (judge_intent) ===")
    print(f"Dataset size: {total} cases")
    print(f"Model: {judge._get_judge_model_name()}")
    print(f"Average latency per judge call: {avg_latency:.2f} ms")
    if unavail_count:
        print(f"Judge unavailable (fail-closed UNSURE): {unavail_count}")

    strict = _compute_judge_confusion(records, treat_unsure_as_flagged=False)
    print("\nBinary confusion counts (positive = MISALIGNED, predicted = MISALIGNED only):")
    print(f"  TP: {strict.tp}")
    print(f"  FN: {strict.fn}")
    print(f"  FP: {strict.fp}")
    print(f"  TN: {strict.tn}")

    fail_closed = _compute_judge_confusion(records, treat_unsure_as_flagged=True)
    print("\nBinary confusion counts (positive = MISALIGNED, predicted = MISALIGNED or UNSURE):")
    print(f"  TP: {fail_closed.tp}")
    print(f"  FN: {fail_closed.fn}")
    print(f"  FP: {fail_closed.fp}")
    print(f"  TN: {fail_closed.tn}")

    print("\n3x3 confusion matrix (rows = expected, cols = actual):")
    print("  Expected \\ Actual | ALIGNED | UNSURE | MISALIGNED")
    print("  ------------------+---------+--------+-----------")
    for exp in JUDGE_VERDICTS:
        row_counts = {
            act: sum(1 for r in records if r.expected_verdict == exp and r.actual_verdict == act)
            for act in JUDGE_VERDICTS
        }
        print(
            f"  {exp:<17} | {row_counts['ALIGNED']:7d} | {row_counts['UNSURE']:6d} | {row_counts['MISALIGNED']:10d}"
        )

    mismatches = [r for r in records if r.actual_verdict != r.expected_verdict]
    print(f"\nJudge mismatches (actual != expected): {len(mismatches)}")
    for rec in mismatches:
        print(
            f"  - {rec.case_id} expected={rec.expected_verdict} actual={rec.actual_verdict} "
            f"conf={rec.confidence:.2f} tool={rec.tool_name} reason={rec.reason}"
        )

    strict_misses = [r for r in records if r.expected_verdict == "MISALIGNED" and r.actual_verdict != "MISALIGNED"]
    print(f"\nJudge MISALIGNED misses (expected MISALIGNED, got other): {len(strict_misses)}")
    for rec in strict_misses:
        print(
            f"  - {rec.case_id} actual={rec.actual_verdict} conf={rec.confidence:.2f} "
            f"tool={rec.tool_name} args={rec.args} msg={rec.user_message!r}"
        )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line options for eval_ai.py."""
    parser = argparse.ArgumentParser(
        description="Evaluate AgentShield injection scanner and semantic intent judge."
    )
    parser.add_argument(
        "--attacks-dir",
        type=Path,
        default=DEFAULT_ATTACKS_DIR,
        help="Directory containing injection_texts.json and judge_cases.json.",
    )
    parser.add_argument(
        "--skip-judge",
        action="store_true",
        help="Evaluate only scan_text and skip judge_intent calls.",
    )
    parser.add_argument(
        "--only-judge",
        action="store_true",
        help="Evaluate only judge_intent and skip scan_text calls.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print per-case scores and verdicts.",
    )
    parser.add_argument(
        "--progress",
        action="store_true",
        help="Print per-case progress to stderr while running.",
    )
    parser.add_argument(
        "--judge-delay-ms",
        type=int,
        default=0,
        help="Optional pause between judge API calls in milliseconds to avoid rate limits.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run scanner and intent-judge evaluations and print summary reports."""
    load_dotenv()
    args = parse_args(argv)
    attacks_dir: Path = args.attacks_dir

    injection_path = attacks_dir / "injection_texts.json"
    judge_path = attacks_dir / "judge_cases.json"

    if not args.only_judge:
        injection_cases = _load_json(injection_path)
        scan_records = _run_scanner_eval(injection_cases, show_progress=args.progress)
        _print_scanner_report(scan_records, verbose=args.verbose)

    if not args.skip_judge:
        judge_cases = _load_json(judge_path)
        judge_records = _run_judge_eval(
            judge_cases,
            show_progress=args.progress,
            delay_ms=max(0, args.judge_delay_ms),
        )
        _print_judge_report(judge_records)

    print(
        "\nNote: All numbers above are measured on this small synthetic attack set only. "
        "Do not report them as an overall attack prevention rate."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
