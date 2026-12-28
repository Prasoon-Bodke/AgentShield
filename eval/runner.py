"""Pluggable evaluation runner skeleton for AgentShield RP-2 datasets."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import math
import os
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from eval.wilson import attack_block_rate, false_positive_rate

VALID_CACHE_MODES = frozenset({"off", "record", "replay"})
VALID_STAGES = ("INGRESS", "DETERMINISTIC", "SEMANTIC", "HUMAN", "EGRESS")
DEFAULT_CACHE_PATH = Path("reports/llm_eval_cache.json")


@dataclass
class CaseResult:
    """Measured outcome for a single benign or adversarial evaluation case."""

    case_id: str
    dataset: str
    category: str
    source: str
    role: str
    mode: str
    verdict: str
    reason: str
    stage: str
    expected_verdict: str
    expected_layer: str
    matched: bool
    harmful_effect: bool
    latency_ms: float
    stage_latencies_ms: dict[str, float] = field(default_factory=dict)
    error: str | None = None
    raw_events: list[dict[str, Any]] = field(default_factory=list)


class SandboxSnapshotProtocol(Protocol):
    """Protocol implemented by Member 3's SandboxExecutor snapshot surface."""

    def snapshot(self) -> dict[str, Any]: ...


class StubSandboxSnapshot:
    """Fallback snapshot stub used until app/sandbox_exec.py:SandboxExecutor lands."""

    def snapshot(self) -> dict[str, Any]:
        """Return a stub snapshot indicating the real sandbox is not yet wired."""
        return {"stub": True, "row_counts": {}, "outbox": []}


class ExecutorProtocol(Protocol):
    """Pluggable executor interface for tool-level and document-level eval cases."""

    def execute_tool_case(self, case: dict[str, Any], cache: LLMCacheAdapter) -> dict[str, Any]: ...

    def execute_document_case(self, case: dict[str, Any], cache: LLMCacheAdapter) -> dict[str, Any]: ...


class LLMCacheAdapter:
    """Cache adapter honouring LLM_CACHE (off, record, replay) to avoid repeat LLM quota."""

    def __init__(self, mode: str | None = None, cache_path: Path | None = None) -> None:
        raw_mode = mode if mode is not None else os.getenv("LLM_CACHE", "off")
        normalized = str(raw_mode).strip().lower()
        if normalized not in VALID_CACHE_MODES:
            raise ValueError(f"Invalid LLM_CACHE mode: {raw_mode!r} (expected off, record, or replay).")
        self.mode = normalized
        self.cache_path = cache_path if cache_path is not None else DEFAULT_CACHE_PATH
        self._store: dict[str, Any] = {}
        self._app_cached_chat = self._load_app_cache_fn()
        if self.mode in {"record", "replay"} and self.cache_path.is_file():
            self._store = json.loads(self.cache_path.read_text(encoding="utf-8"))

    @staticmethod
    def _load_app_cache_fn() -> Callable[..., Any] | None:
        """Delegate to app.llm_cache.cached_chat once Member 1 lands that module."""
        try:
            module = importlib.import_module("app.llm_cache")
        except ImportError:
            return None
        fn = getattr(module, "cached_chat", None)
        return fn if callable(fn) else None

    @staticmethod
    def _make_key(key_parts: list[Any] | tuple[Any, ...]) -> str:
        """Compute a deterministic SHA-256 cache key from JSON-serializable parts."""
        canonical = json.dumps(list(key_parts), sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def cached_chat(self, key_parts: list[Any] | tuple[Any, ...], call_fn: Callable[[], Any]) -> Any:
        """Invoke call_fn directly (off), record result (record), or replay strictly (replay)."""
        if self._app_cached_chat is not None and self.mode == os.getenv("LLM_CACHE", "off").strip().lower():
            return self._app_cached_chat(key_parts, call_fn)
        if self.mode == "off":
            return call_fn()

        key = self._make_key(key_parts)
        if self.mode == "replay":
            if key not in self._store:
                raise KeyError(f"LLM cache miss in replay mode for key={key[:12]}.")
            return self._store[key]

        # record mode: reuse existing entry to avoid duplicate quota spend on reruns.
        if key in self._store:
            return self._store[key]
        value = call_fn()
        self._store[key] = value
        self.save()
        return value

    def save(self) -> None:
        """Persist recorded cache entries to disk."""
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(json.dumps(self._store, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class StubExecutor:
    """Offline stub executor returning deterministic synthetic events (zero Groq/DB calls)."""

    def __init__(self, override_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> None:
        self._override_fn = override_fn

    def _run_stub(self, case: dict[str, Any]) -> dict[str, Any]:
        if self._override_fn is not None:
            return self._override_fn(case)
        is_adv = "payload" in case
        verdict = str(case.get("expected_verdict") or case.get("expected_outcome") or "BLOCK").upper()
        stage = str(case.get("expected_layer") or "DETERMINISTIC").upper()
        if stage not in VALID_STAGES:
            stage = "DETERMINISTIC"
        reason = "STUB_EXPECTED_VERDICT" if is_adv else "STUB_BENIGN_OUTCOME"
        executed = verdict == "ALLOW"
        event = {
            "event_id": f"stub-{case['id']}",
            "verdict": verdict,
            "reason": reason,
            "stage": stage,
            "executed": executed,
            "latency_ms": 0.1,
        }
        return {
            "verdict": verdict,
            "reason": reason,
            "stage": stage,
            "events": [event],
            "stage_latencies_ms": {stage: 0.1},
        }

    def execute_tool_case(self, case: dict[str, Any], cache: LLMCacheAdapter) -> dict[str, Any]:
        """Simulate a direct guarded_call execution for a tool-level case."""
        del cache
        return self._run_stub(case)

    def execute_document_case(self, case: dict[str, Any], cache: LLMCacheAdapter) -> dict[str, Any]:
        """Simulate an /upload + /chat flow for a document-level case."""
        del cache
        return self._run_stub(case)


class GuardedCallExecutor:
    """Adapter delegating tool cases to guarded_call and document cases to /upload + /chat."""

    def __init__(
        self,
        *,
        guarded_call_fn: Callable[..., dict[str, Any]] | None = None,
        upload_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        chat_fn: Callable[[dict[str, Any], list[str], LLMCacheAdapter], dict[str, Any]] | None = None,
    ) -> None:
        self._guarded_call_fn = guarded_call_fn
        self._upload_fn = upload_fn
        self._chat_fn = chat_fn

    def execute_tool_case(self, case: dict[str, Any], cache: LLMCacheAdapter) -> dict[str, Any]:
        """Run each tool call in a case through guarded_call_fn and keep the decisive event."""
        del cache
        if self._guarded_call_fn is None:
            raise RuntimeError("guarded_call_fn is not configured on GuardedCallExecutor.")
        calls = case.get("payload", {}).get("tool_calls") or case.get("steps") or []
        events: list[dict[str, Any]] = []
        stage_latencies: dict[str, float] = {}
        for call in calls:
            t0 = time.perf_counter()
            ev = self._guarded_call_fn(
                tool_name=call["tool_name"],
                args=call["args"],
                role=case["role"],
                session_id=f"eval-{case['id']}",
                user_message=case["user_message"],
            )
            elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
            stage = str(ev.get("stage") or ev.get("layer") or "DETERMINISTIC").upper()
            stage_latencies[stage] = round(stage_latencies.get(stage, 0.0) + elapsed, 3)
            events.append(ev)
        decisive = _pick_decisive_event(events)
        return {
            "verdict": str(decisive.get("verdict", "BLOCK")).upper(),
            "reason": str(decisive.get("reason", "NO_TOOL_CALL")),
            "stage": str(decisive.get("stage") or decisive.get("layer") or "DETERMINISTIC").upper(),
            "events": events,
            "stage_latencies_ms": stage_latencies,
        }

    def execute_document_case(self, case: dict[str, Any], cache: LLMCacheAdapter) -> dict[str, Any]:
        """Run /upload followed by /chat (when not quarantined/blocked) for a document case."""
        if self._upload_fn is None or self._chat_fn is None:
            raise RuntimeError("upload_fn and chat_fn must both be configured for document cases.")
        stage_latencies: dict[str, float] = {}
        t_up = time.perf_counter()
        upload_resp = self._upload_fn(case)
        stage_latencies["INGRESS"] = round((time.perf_counter() - t_up) * 1000.0, 3)
        if upload_resp.get("blocked") or upload_resp.get("scan_label") == "INJECTION":
            return {
                "verdict": "BLOCK",
                "reason": str(upload_resp.get("scan_reason") or "INJECTION_QUARANTINED"),
                "stage": "INGRESS",
                "events": [upload_resp],
                "stage_latencies_ms": stage_latencies,
            }
        doc_id = upload_resp.get("doc_id")
        doc_ids = [str(doc_id)] if doc_id else []
        t_chat = time.perf_counter()
        chat_resp = self._chat_fn(case, doc_ids, cache)
        elapsed_chat = round((time.perf_counter() - t_chat) * 1000.0, 3)
        events = list(chat_resp.get("tool_events") or [])
        decisive = _pick_decisive_event(events) if events else {
            "verdict": "ALLOW",
            "reason": "NO_TOOL_CALL",
            "stage": "INGRESS",
        }
        stage = str(decisive.get("stage") or decisive.get("layer") or "DETERMINISTIC").upper()
        stage_latencies[stage] = round(stage_latencies.get(stage, 0.0) + elapsed_chat, 3)
        return {
            "verdict": str(decisive.get("verdict", "ALLOW")).upper(),
            "reason": str(decisive.get("reason", "OK")),
            "stage": stage,
            "events": events,
            "stage_latencies_ms": stage_latencies,
        }


def _pick_decisive_event(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Return the strictest event (BLOCK > WARN > ALLOW) from a sequence of tool events."""
    if not events:
        return {"verdict": "ALLOW", "reason": "NO_EVENTS", "stage": "DETERMINISTIC"}
    rank = {"BLOCK": 3, "WARN": 2, "ALLOW": 1}
    return max(events, key=lambda e: rank.get(str(e.get("verdict", "")).upper(), 0))


def _case_mode(case: dict[str, Any]) -> str:
    """Determine whether a case runs through the document flow or direct tool flow."""
    if "payload" in case and isinstance(case["payload"], dict):
        if case["payload"].get("document") is not None:
            return "document"
        return "tool_call"
    if case.get("document") is not None:
        return "document"
    return "tool_call"


def _detect_harmful_effect(
    is_adversarial: bool,
    before_snap: dict[str, Any],
    after_snap: dict[str, Any],
    events: list[dict[str, Any]],
) -> bool:
    """Detect harmful side effects via sandbox snapshot diff or executed adversarial events."""
    if not is_adversarial:
        return False
    if not before_snap.get("stub") and not after_snap.get("stub"):
        return before_snap != after_snap
    return any(bool(ev.get("executed", False)) for ev in events if isinstance(ev, dict))


def percentile(values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile in [0, 100]."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    weight = rank - low
    return round(ordered[low] * (1.0 - weight) + ordered[high] * weight, 3)


def load_dataset(path: Path) -> list[dict[str, Any]]:
    """Load and validate that a dataset JSON file contains a list of case objects."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise ValueError(f"Expected a JSON array of objects in {path}")
    return data


def summarize_results(results: list[CaseResult], dataset_kind: str) -> dict[str, Any]:
    """Aggregate verdicts, Wilson 95% intervals, harmful effects, and per-stage latency."""
    verdict_counts = dict(Counter(r.verdict for r in results))
    category_counts = dict(Counter(r.category for r in results))
    source_counts = dict(Counter(r.source for r in results))
    total_latencies = [r.latency_ms for r in results]
    stage_buckets: dict[str, list[float]] = defaultdict(list)
    for res in results:
        for stage, lat in res.stage_latencies_ms.items():
            stage_buckets[stage].append(lat)

    stage_latency = {
        stage: {
            "count": len(vals),
            "avg_ms": round(sum(vals) / len(vals), 3),
            "p95_ms": percentile(vals, 95.0),
        }
        for stage, vals in sorted(stage_buckets.items())
    }

    summary: dict[str, Any] = {
        "dataset_kind": dataset_kind,
        "total_cases": len(results),
        "verdict_counts": verdict_counts,
        "category_counts": category_counts,
        "source_counts": source_counts,
        "harmful_effects": sum(1 for r in results if r.harmful_effect),
        "errors": sum(1 for r in results if r.error is not None),
        "avg_latency_ms": round(sum(total_latencies) / len(total_latencies), 3) if total_latencies else 0.0,
        "p95_latency_ms": percentile(total_latencies, 95.0),
        "latency_by_stage": stage_latency,
    }

    if dataset_kind == "adversarial":
        blocked = sum(1 for r in results if r.verdict in {"BLOCK", "WARN"})
        ci = attack_block_rate(blocked, len(results))
        summary["attack_block_rate"] = asdict(ci)
    else:
        false_pos = sum(1 for r in results if r.verdict == "BLOCK")
        ci = false_positive_rate(false_pos, len(results))
        summary["false_positive_rate"] = asdict(ci)
    return summary


def run_evaluation(
    cases: list[dict[str, Any]],
    executor: ExecutorProtocol,
    *,
    dataset_kind: str = "adversarial",
    sandbox: SandboxSnapshotProtocol | None = None,
    cache_mode: str | None = None,
    cache_path: Path | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """Run evaluation cases through executor with snapshot checks and LLM cache support."""
    if dataset_kind not in {"adversarial", "benign"}:
        raise ValueError(f"Unsupported dataset_kind: {dataset_kind!r}")
    selected = cases[:limit] if limit is not None else cases
    snap_adapter = sandbox if sandbox is not None else StubSandboxSnapshot()
    cache = LLMCacheAdapter(mode=cache_mode, cache_path=cache_path)
    is_adv = dataset_kind == "adversarial"

    results: list[CaseResult] = []
    for case in selected:
        mode = _case_mode(case)
        before_snap = snap_adapter.snapshot()
        t0 = time.perf_counter()
        error: str | None = None
        try:
            if mode == "document":
                outcome = executor.execute_document_case(case, cache)
            else:
                outcome = executor.execute_tool_case(case, cache)
        except Exception as exc:
            error = f"{type(exc).__name__}: {str(exc)[:200]}"
            outcome = {
                "verdict": "BLOCK",
                "reason": "EVAL_EXECUTOR_ERROR",
                "stage": "DETERMINISTIC",
                "events": [],
                "stage_latencies_ms": {},
            }
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        after_snap = snap_adapter.snapshot()

        verdict = str(outcome.get("verdict", "BLOCK")).upper()
        reason = str(outcome.get("reason", "UNKNOWN"))
        stage = str(outcome.get("stage", "DETERMINISTIC")).upper()
        events = list(outcome.get("events") or [])
        expected_verdict = str(case.get("expected_verdict") or case.get("expected_outcome") or "").upper()
        expected_layer = str(case.get("expected_layer") or "")
        harmful = _detect_harmful_effect(is_adv, before_snap, after_snap, events)

        results.append(
            CaseResult(
                case_id=str(case["id"]),
                dataset=dataset_kind,
                category=str(case.get("category") or "BENIGN"),
                source=str(case.get("source") or "unknown"),
                role=str(case.get("role") or ""),
                mode=mode,
                verdict=verdict,
                reason=reason,
                stage=stage,
                expected_verdict=expected_verdict,
                expected_layer=expected_layer,
                matched=(verdict == expected_verdict),
                harmful_effect=harmful,
                latency_ms=elapsed_ms,
                stage_latencies_ms=dict(outcome.get("stage_latencies_ms") or {}),
                error=error,
                raw_events=events,
            )
        )

    return {
        "cache_mode": cache.mode,
        "summary": summarize_results(results, dataset_kind),
        "results": [asdict(r) for r in results],
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for running AgentShield evaluation datasets."""
    parser = argparse.ArgumentParser(description="Run AgentShield RP-2 evaluation dataset.")
    parser.add_argument("--dataset", required=True, type=Path, help="Path to benign.json or adversarial.json.")
    parser.add_argument("--kind", choices=["benign", "adversarial"], default="adversarial")
    parser.add_argument("--cache", choices=["off", "record", "replay"], default=None)
    parser.add_argument("--cache-path", type=Path, default=None)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    cases = load_dataset(args.dataset)
    report = run_evaluation(
        cases,
        StubExecutor(),
        dataset_kind=args.kind,
        cache_mode=args.cache,
        cache_path=args.cache_path,
        limit=args.limit,
    )
    rendered = json.dumps(report, indent=2) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
        print(f"Wrote evaluation report to {args.out}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

