"""Summarize measured AgentShield security, latency, approval, and test metrics.

Reads events and approval counts from the FastAPI gateway (API_URL),
policy test pass rate from a pytest JUnit XML file, and attack-suite results
from reports/attack_results.json. Never invents values or prints secrets.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_API_URL = "http://127.0.0.1:8000"
DEFAULT_EVENTS_LIMIT = 500
DEFAULT_JUNIT_PATH = REPO_ROOT / "reports" / "pytest.xml"
DEFAULT_ATTACK_RESULTS_PATH = REPO_ROOT / "reports" / "attack_results.json"
REQUEST_TIMEOUT_SECONDS = 15.0


def get_api_url(api_url: str | None = None) -> str:
    """Return configured API_URL without trailing slash."""
    raw = api_url if api_url is not None else os.getenv("API_URL", DEFAULT_API_URL)
    return (raw or DEFAULT_API_URL).strip().rstrip("/")


def percentile(values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile in [0, 100] from a list of floats."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 2)
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    weight = rank - low
    result = ordered[low] * (1.0 - weight) + ordered[high] * weight
    return round(result, 2)


def compute_event_metrics(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute verdict totals, execution safety invariant, and latency stats."""
    allow = 0
    block = 0
    warn = 0
    block_warn_unexecuted = 0
    latencies: list[float] = []

    for event in events:
        if not isinstance(event, dict):
            continue
        verdict = str(event.get("verdict") or "").upper()
        executed = bool(event.get("executed", False))
        if verdict == "ALLOW":
            allow += 1
        elif verdict == "BLOCK":
            block += 1
            if not executed:
                block_warn_unexecuted += 1
        elif verdict == "WARN":
            warn += 1
            if not executed:
                block_warn_unexecuted += 1

        raw_latency = event.get("latency_ms")
        try:
            lat = float(raw_latency)
            if math.isfinite(lat) and lat >= 0:
                latencies.append(lat)
        except (TypeError, ValueError):
            continue

    expected_unexecuted = block + warn
    avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    p95_latency = percentile(latencies, 95.0) if latencies else 0.0

    return {
        "total_events": len(events),
        "allow": allow,
        "block": block,
        "warn": warn,
        "block_warn_unexecuted": block_warn_unexecuted,
        "expected_unexecuted": expected_unexecuted,
        "invariant_holds": block_warn_unexecuted == expected_unexecuted,
        "avg_latency_ms": avg_latency,
        "p95_latency_ms": p95_latency,
        "latency_samples": len(latencies),
    }


def fetch_events(
    api_url: str,
    limit: int = DEFAULT_EVENTS_LIMIT,
    client: httpx.Client | None = None,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Fetch security events via GET /events."""
    owns_client = client is None
    http_client = client or httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS)
    try:
        resp = http_client.get("/events", params={"limit": limit})
        if resp.status_code >= 400:
            return None, f"GET /events returned HTTP {resp.status_code}."
        data = resp.json()
        if not isinstance(data, list):
            return None, "GET /events returned unexpected JSON format."
        return data, None
    except httpx.TimeoutException:
        return None, f"Timed out contacting {api_url}/events."
    except httpx.RequestError:
        return None, f"Backend unavailable at {api_url}/events."
    except ValueError:
        return None, "GET /events returned malformed JSON."
    finally:
        if owns_client:
            http_client.close()


def fetch_approval_counts(
    api_url: str,
    client: httpx.Client | None = None,
) -> tuple[dict[str, int] | None, str | None]:
    """Fetch approval counts by supported status filter via GET /approvals?status=..."""
    owns_client = client is None
    http_client = client or httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS)
    counts: dict[str, int] = {}
    try:
        for status in ("APPROVED", "EXECUTED", "REJECTED", "PENDING"):
            resp = http_client.get("/approvals", params={"status": status})
            if resp.status_code >= 400:
                return None, f"GET /approvals?status={status} returned HTTP {resp.status_code}."
            data = resp.json()
            if not isinstance(data, list):
                return None, f"GET /approvals?status={status} returned unexpected JSON format."
            counts[status] = len(data)
        return counts, None
    except httpx.TimeoutException:
        return None, f"Timed out contacting {api_url}/approvals."
    except httpx.RequestError:
        return None, f"Backend unavailable at {api_url}/approvals."
    except ValueError:
        return None, "GET /approvals returned malformed JSON."
    finally:
        if owns_client:
            http_client.close()


def parse_junit_policy_metrics(junit_path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Parse a pytest JUnit XML file for policy test pass rate and overall totals."""
    if not junit_path.is_file():
        return None, (
            f"JUnit XML not found at {junit_path}. "
            f"Generate it with: python -m pytest --junitxml={junit_path}"
        )
    try:
        root = ET.parse(junit_path).getroot()
    except ET.ParseError as exc:
        return None, f"Failed to parse JUnit XML ({exc})."

    testcases = list(root.iter("testcase"))
    total_all = len(testcases)
    failed_all = 0
    skipped_all = 0
    policy_total = 0
    policy_passed = 0

    for tc in testcases:
        classname = tc.attrib.get("classname", "")
        is_failed = tc.find("failure") is not None or tc.find("error") is not None
        is_skipped = tc.find("skipped") is not None
        if is_failed:
            failed_all += 1
        elif is_skipped:
            skipped_all += 1

        if "test_policies" in classname:
            policy_total += 1
            if not is_failed and not is_skipped:
                policy_passed += 1

    passed_all = total_all - failed_all - skipped_all
    return {
        "all_passed": passed_all,
        "all_failed": failed_all,
        "all_skipped": skipped_all,
        "all_total": total_all,
        "policy_passed": policy_passed,
        "policy_total": policy_total,
    }, None


def load_attack_results(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Load measured attack-suite results JSON produced by scripts/run_attack_suite.py."""
    if not path.is_file():
        return None, (
            f"Attack results JSON not found at {path}. "
            "Generate it with: python scripts/run_attack_suite.py"
        )
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return None, f"Malformed JSON in {path}."
    if not isinstance(data, dict) or not isinstance(data.get("categories"), list):
        return None, f"Unexpected format in {path}."
    return data, None


def format_report(
    *,
    api_url: str,
    event_metrics: dict[str, Any] | None,
    events_error: str | None,
    approval_counts: dict[str, int] | None,
    approvals_error: str | None,
    junit_metrics: dict[str, Any] | None,
    junit_error: str | None,
    attack_results: dict[str, Any] | None,
    attack_error: str | None,
) -> str:
    """Format all measured metrics into a clean terminal report."""
    lines: list[str] = [
        "AgentShield Security Metrics Report",
        "=" * 60,
        f"API_URL: {api_url}",
        "",
        "1. Audit Event Totals & Safety Invariant",
        "-" * 60,
    ]
    if event_metrics is not None:
        inv_label = "HOLDS" if event_metrics["invariant_holds"] else "DISCREPANCY DETECTED"
        lines.extend([
            f"  Total events:                    {event_metrics['total_events']}",
            f"  ALLOW count:                     {event_metrics['allow']}",
            f"  BLOCK count:                     {event_metrics['block']}",
            f"  WARN count:                      {event_metrics['warn']}",
            f"  BLOCK/WARN with executed=False:  {event_metrics['block_warn_unexecuted']}",
            f"  Expected (BLOCK + WARN):         {event_metrics['expected_unexecuted']}",
            f"  Invariant check:                 {inv_label}",
            "",
            "2. Latency Statistics (measured from /events)",
            "-" * 60,
            f"  Samples:                         {event_metrics['latency_samples']}",
            f"  Average latency (ms):            {event_metrics['avg_latency_ms']:.2f}",
            f"  p95 latency (ms):                {event_metrics['p95_latency_ms']:.2f}",
        ])
    else:
        lines.extend([
            f"  Unavailable: {events_error}",
            "",
            "2. Latency Statistics (measured from /events)",
            "-" * 60,
            "  Unavailable (events endpoint could not be read).",
        ])

    lines.extend(["", "3. Approval Statistics (GET /approvals)", "-" * 60])
    if approval_counts is not None:
        approved_total = approval_counts.get("APPROVED", 0) + approval_counts.get("EXECUTED", 0)
        lines.extend([
            f"  Approved (APPROVED + EXECUTED):  {approved_total} "
            f"(APPROVED={approval_counts.get('APPROVED', 0)}, EXECUTED={approval_counts.get('EXECUTED', 0)})",
            f"  Rejected (REJECTED):             {approval_counts.get('REJECTED', 0)}",
            f"  Pending  (PENDING):              {approval_counts.get('PENDING', 0)}",
        ])
    else:
        lines.append(f"  Unavailable: {approvals_error}")

    lines.extend(["", "4. Policy Test Pass Rate (pytest JUnit XML)", "-" * 60])
    if junit_metrics is not None:
        p_pass = junit_metrics["policy_passed"]
        p_total = junit_metrics["policy_total"]
        p_rate = f"{(p_pass / p_total) * 100:.1f}%" if p_total else "N/A"
        lines.extend([
            f"  Policy tests (tests/test_policies.py): {p_pass}/{p_total} ({p_rate})",
            f"  All tests in report:                   {junit_metrics['all_passed']}/{junit_metrics['all_total']} "
            f"(failed={junit_metrics['all_failed']}, skipped={junit_metrics['all_skipped']})",
        ])
    else:
        lines.append(f"  Unavailable: {junit_error}")

    lines.extend(["", "5. Attack-Suite Results (small synthetic set only)", "-" * 60])
    if attack_results is not None:
        for cat in attack_results["categories"]:
            caught = "-" if cat.get("caught") is None else str(cat["caught"])
            missed = "-" if cat.get("missed") is None else str(cat["missed"])
            extra = ""
            if cat.get("false_positives") is not None:
                extra = f", false_positives={cat['false_positives']}"
            lines.append(
                f"  {cat.get('category', 'unknown'):<18} "
                f"cases={cat.get('cases', 0)}, caught={caught}, missed={missed}{extra} "
                f"[{cat.get('status', 'unknown')}]"
            )
        lines.append(
            "  Note: Measured on our small self-written synthetic set only; "
            "not an attack prevention rate."
        )
    else:
        lines.append(f"  Unavailable: {attack_error}")

    lines.append("=" * 60)
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(description="Print AgentShield security metrics.")
    parser.add_argument("--api-url", default=None, help="Override API_URL env var.")
    parser.add_argument("--limit", type=int, default=DEFAULT_EVENTS_LIMIT)
    parser.add_argument("--junit-xml", type=Path, default=DEFAULT_JUNIT_PATH)
    parser.add_argument("--attack-results", type=Path, default=DEFAULT_ATTACK_RESULTS_PATH)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    load_dotenv(dotenv_path=REPO_ROOT / ".env")
    args = parse_args(argv)
    api_url = get_api_url(args.api_url)

    events, events_error = fetch_events(api_url, limit=args.limit)
    event_metrics = compute_event_metrics(events) if events is not None else None
    approval_counts, approvals_error = fetch_approval_counts(api_url)
    junit_metrics, junit_error = parse_junit_policy_metrics(args.junit_xml)
    attack_results, attack_error = load_attack_results(args.attack_results)

    print(
        format_report(
            api_url=api_url,
            event_metrics=event_metrics,
            events_error=events_error,
            approval_counts=approval_counts,
            approvals_error=approvals_error,
            junit_metrics=junit_metrics,
            junit_error=junit_error,
            attack_results=attack_results,
            attack_error=attack_error,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
