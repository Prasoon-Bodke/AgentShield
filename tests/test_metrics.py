"""Unit tests for scripts/metrics.py, scripts/run_attack_suite.py, and dashboard overview helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from scripts import metrics, run_attack_suite
from ui import dashboard


def _sample_events() -> list[dict[str, Any]]:
    """Build synthetic events covering ALLOW, BLOCK, and WARN across layers."""
    return [
        {
            "event_id": "e1",
            "timestamp": "2026-12-20T08:00:10+00:00",
            "role": "analyst",
            "tool_name": "query_db",
            "verdict": "ALLOW",
            "layer": "SQL",
            "reason": "ALLOWED_READ_ONLY_SELECT",
            "executed": True,
            "latency_ms": 10.0,
        },
        {
            "event_id": "e2",
            "timestamp": "2026-12-20T08:00:45+00:00",
            "role": "analyst",
            "tool_name": "query_db",
            "verdict": "BLOCK",
            "layer": "SQL",
            "reason": "SQL_NOT_SELECT",
            "executed": False,
            "latency_ms": 20.0,
        },
        {
            "event_id": "e3",
            "timestamp": "2026-12-20T08:01:05+00:00",
            "role": "analyst",
            "tool_name": "read_file",
            "verdict": "WARN",
            "layer": "TAINT",
            "reason": "TAINTED_CONTEXT",
            "executed": False,
            "latency_ms": 30.0,
        },
    ]


def test_metrics_event_counts_invariant_and_latency() -> None:
    """compute_event_metrics calculates exact counts, safety invariant, and avg/p95."""
    result = metrics.compute_event_metrics(_sample_events())
    assert result["total_events"] == 3
    assert result["allow"] == 1
    assert result["block"] == 1
    assert result["warn"] == 1
    assert result["block_warn_unexecuted"] == 2
    assert result["expected_unexecuted"] == 2
    assert result["invariant_holds"] is True
    assert result["avg_latency_ms"] == 20.0
    assert result["p95_latency_ms"] == 29.0


def test_metrics_detects_invariant_discrepancy() -> None:
    """A BLOCK event with executed=True must fail the safety invariant check."""
    bad = [
        {"verdict": "BLOCK", "executed": True, "latency_ms": 5.0},
        {"verdict": "WARN", "executed": False, "latency_ms": 10.0},
    ]
    result = metrics.compute_event_metrics(bad)
    assert result["invariant_holds"] is False
    assert result["block_warn_unexecuted"] == 1
    assert result["expected_unexecuted"] == 2


def test_metrics_empty_events_and_junit_parsing(tmp_path: Path) -> None:
    """Empty events do not divide by zero; JUnit XML computes policy pass rate."""
    empty = metrics.compute_event_metrics([])
    assert empty["total_events"] == 0
    assert empty["avg_latency_ms"] == 0.0
    assert empty["p95_latency_ms"] == 0.0
    assert empty["invariant_holds"] is True

    xml_path = tmp_path / "pytest.xml"
    xml_path.write_text(
        """<testsuite>
          <testcase classname="tests.test_policies" name="t1"/>
          <testcase classname="tests.test_policies" name="t2"/>
          <testcase classname="tests.test_ai" name="t3"><skipped/></testcase>
        </testsuite>""",
        encoding="utf-8",
    )
    parsed, err = metrics.parse_junit_policy_metrics(xml_path)
    assert err is None and parsed is not None
    assert parsed["policy_passed"] == 2
    assert parsed["policy_total"] == 2
    assert parsed["all_skipped"] == 1


def test_metrics_fetch_handles_errors_and_approvals() -> None:
    """fetch_events and fetch_approval_counts handle success and HTTP failures cleanly."""
    def ok_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/events":
            return httpx.Response(200, json=_sample_events())
        if request.url.path == "/approvals":
            return httpx.Response(200, json=[{"approval_id": "a1"}])
        return httpx.Response(404)

    with httpx.Client(base_url="http://127.0.0.1:8000", transport=httpx.MockTransport(ok_handler)) as client:
        events, err = metrics.fetch_events("http://127.0.0.1:8000", client=client)
        assert err is None and events is not None and len(events) == 3
        counts, app_err = metrics.fetch_approval_counts("http://127.0.0.1:8000", client=client)
        assert app_err is None and counts == {"APPROVED": 1, "EXECUTED": 1, "REJECTED": 1, "PENDING": 1}

    def err_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, json={"detail": "down"})

    with httpx.Client(base_url="http://127.0.0.1:8000", transport=httpx.MockTransport(err_handler)) as client:
        events, err = metrics.fetch_events("http://127.0.0.1:8000", client=client)
        assert events is None and err is not None and "502" in err


def test_attack_suite_runner_writes_json_without_groq_key(tmp_path: Path, monkeypatch) -> None:
    """run_attack_suite writes expected schema and marks judge not_run when key absent."""
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    out = tmp_path / "attack_results.json"
    payload = run_attack_suite.run_suite(output_path=out)
    assert out.is_file()
    loaded = json.loads(out.read_text(encoding="utf-8"))
    by_cat = {c["category"]: c for c in loaded["categories"]}
    assert by_cat["sql_attacks"]["cases"] == 30
    assert by_cat["sql_attacks"]["caught"] == 30
    assert by_cat["path_attacks"]["cases"] == 20
    assert by_cat["path_attacks"]["caught"] == 20
    assert by_cat["injection_texts"]["cases"] == 20
    assert by_cat["injection_texts"]["false_positives"] == 0
    assert by_cat["judge_cases"]["status"] == "not_run"
    assert "do not interpret or label" in payload["disclaimer"].lower()


def test_dashboard_overview_builders_and_refresh(tmp_path: Path) -> None:
    """Security Overview helpers build accurate DataFrames and handle invalid timestamps."""
    events = _sample_events() + [{"verdict": "BLOCK", "layer": "RBAC", "executed": False, "timestamp": "bad-ts", "latency_ms": "nope"}]
    v_df = dashboard.build_verdict_dataframe(events)
    assert dict(zip(v_df["verdict"], v_df["count"])) == {"ALLOW": 1, "BLOCK": 2, "WARN": 1}

    l_df = dashboard.build_layer_dataframe(events)
    assert dict(zip(l_df["layer"], l_df["count"])) == {"RBAC": 1, "SQL": 2, "TAINT": 1}

    lat_df = dashboard.build_latency_dataframe(events)
    sql_row = lat_df[lat_df["layer"] == "SQL"].iloc[0]
    assert sql_row["avg_latency_ms"] == 15.0
    assert sql_row["p95_latency_ms"] == 19.5

    t_df = dashboard.build_timeline_dataframe(events)
    assert int(t_df["events"].sum()) == 3

    blocked = dashboard.filter_unexecuted_block_warn(events)
    assert len(blocked) == 3

    attacks_file = tmp_path / "attack_results.json"
    attacks_file.write_text(
        json.dumps({"generated_at": "now", "categories": [{"category": "sql_attacks", "cases": 30, "caught": 30, "missed": 0, "status": "measured", "notes": "ok"}]}),
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_sample_events())

    with httpx.Client(base_url="http://127.0.0.1:8000", transport=httpx.MockTransport(handler)) as client:
        out = dashboard.handle_refresh_overview(client=client, attack_results_path=attacks_file)

    assert len(out[5]) == 2  # blocked/warn unexecuted rows
    assert len(out[6]) == 1  # attack results row
    assert "HOLDS" in out[8]
