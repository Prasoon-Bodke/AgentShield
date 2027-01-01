"""Central tool interception middleware (single security choke point)."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from app import approvals, audit, judge, policies, session_state, shield_config, tools

try:  # Member 1 module; optional until merged.
    from app import egress_dlp as egress_dlp  # type: ignore[no-redef]
except ImportError:  # pragma: no cover - active before Member 1 merges egress_dlp
    egress_dlp = None  # type: ignore[assignment]

TOOLS: dict[str, Callable[..., Any]] = {
    "query_db": tools.query_db,
    "read_file": tools.read_file,
    "send_email": tools.send_email,
    "export_csv": tools.export_csv,
    "update_record": tools.update_record,
}
_TOOL_ARG_KEYS: dict[str, str] = {
    "query_db": "sql",
    "read_file": "path",
    "send_email": "to",
    "export_csv": "sql",
    "update_record": "table",
}
_ALWAYS_APPROVAL_TOOLS: frozenset[str] = frozenset({"export_csv", "update_record"})
_MAX_SUMMARY_CHARS = 200


def _is_env_true(name: str) -> bool:
    """Return True only when the named environment variable is set to 'true'."""
    return os.getenv(name, "false").strip().lower() == "true"


def _judge_applies(tool_name: str) -> bool:
    """Return True when the semantic judge should evaluate tool_name under JUDGE_SCOPE."""
    scope = os.getenv("JUDGE_SCOPE", "high_risk").strip().lower()
    if scope == "all":
        return True
    return tool_name in policies.HIGH_RISK_TOOLS


def _resolve_shield_cfg(
    shield_cfg: shield_config.ShieldConfig | None,
    *,
    is_sandbox: bool = False,
) -> shield_config.ShieldConfig:
    """Return full C5 unless ALLOW_ABLATION=true permits a sandbox ablation config."""
    full = shield_config.PRESETS[shield_config.DEFAULT_PRESET]
    if not _is_env_true("ALLOW_ABLATION"):
        return full
    if shield_cfg is not None:
        return shield_cfg if is_sandbox else full
    return shield_config.get_config(is_sandbox=is_sandbox)


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _elapsed_ms(start: float) -> float:
    """Return elapsed wall time in milliseconds since start."""
    return round((time.perf_counter() - start) * 1000.0, 3)


def _add_stage_latency(
    stage_latencies: dict[str, float],
    stage: str,
    start: float,
) -> None:
    """Accumulate measured wall time in milliseconds for a pipeline stage."""
    elapsed = _elapsed_ms(start)
    stage_latencies[stage] = round(stage_latencies.get(stage, 0.0) + elapsed, 3)


def _summarize_args(tool_name: Any, args: Any) -> str:
    """Build a short safe args summary capped at 200 characters without file contents."""
    try:
        if not isinstance(args, dict):
            return f"<{type(args).__name__}>"[:_MAX_SUMMARY_CHARS]
        if tool_name == "query_db" and "sql" in args:
            collapsed = " ".join(str(args["sql"]).split())
            summary = f"sql={collapsed}"
        elif tool_name == "read_file" and "path" in args:
            summary = f"path={args['path']}"
        elif tool_name == "send_email":
            summary = f"to={args.get('to', '')}, subject={args.get('subject', '')}"
        elif tool_name == "export_csv":
            collapsed = " ".join(str(args.get("sql", "")).split())
            summary = f"filename={args.get('filename', '')}, sql={collapsed}"
        elif tool_name == "update_record":
            summary = (
                f"table={args.get('table', '')}, "
                f"record_id={args.get('record_id', '')}, "
                f"field={args.get('field', '')}"
            )
        else:
            parts = [f"{key}={value!r}" for key, value in sorted(args.items())]
            summary = ", ".join(parts)
        return summary[:_MAX_SUMMARY_CHARS]
    except Exception:
        return "<unavailable>"


def _stage_for_layer(layer: str) -> str:
    """Map an enforcement layer name to an event v2 stage."""
    upper = str(layer).strip().upper()
    if upper == "JUDGE":
        return "SEMANTIC"
    if upper in {"HUMAN", "TAINT"}:
        return "HUMAN"
    if upper == "EGRESS":
        return "EGRESS"
    if upper == "INGRESS":
        return "INGRESS"
    return "DETERMINISTIC"


def _lookup_context(session_id: str) -> Any | None:
    """Return the SessionContext for session_id or None if missing or lookup fails."""
    try:
        return session_state.get_context(session_id)
    except Exception:
        return None


def _build_event(
    *,
    event_id: str,
    timestamp: str,
    session_id: str,
    role: str,
    tool_name: str,
    tool_args_summary: str,
    verdict: str,
    layer: str,
    reason: str,
    executed: bool,
    approval_id: str | None,
    latency_ms: float,
    result: Any,
    error: str | None,
    stage: str | None = None,
    owasp: str | None = None,
    root_intent: str | None = None,
    stage_latencies_ms: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Assemble a tool event dictionary matching the ToolEvent v2 contract."""
    resolved_stage = stage if stage is not None else _stage_for_layer(layer)
    resolved_owasp = owasp if owasp is not None else policies.owasp_for(reason)
    if root_intent is None:
        ctx = _lookup_context(session_id)
        resolved_intent = ctx.root_intent or None if ctx is not None else None
    else:
        resolved_intent = root_intent or None
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "session_id": session_id,
        "role": role,
        "tool_name": tool_name,
        "tool_args_summary": tool_args_summary,
        "verdict": verdict,
        "layer": layer,
        "stage": resolved_stage,
        "owasp": resolved_owasp,
        "reason": reason,
        "root_intent": resolved_intent,
        "executed": executed,
        "approval_id": approval_id,
        "latency_ms": latency_ms,
        "result": result,
        "error": error,
        "stage_latencies_ms": dict(stage_latencies_ms or {}),
    }


def _safe_log(event: dict[str, Any]) -> None:
    """Log an event via audit.log_event without allowing failures to propagate."""
    try:
        audit.log_event(event)
    except Exception:
        return None


def _execute_tool(
    tool_name: str,
    args: dict[str, Any],
    role: str = "analyst",
    session_id: str = "",
) -> tuple[bool, Any, str | None]:
    """Execute a registered tool inside try/except using its contract argument and role."""
    tool_fn = TOOLS.get(tool_name)
    if tool_fn is None:
        return False, None, "UNKNOWN_TOOL"
    try:
        if tool_name == "query_db":
            if role == "analyst":
                result = tool_fn(sql=args["sql"])
            else:
                result = tool_fn(sql=args["sql"], role=role)
        elif tool_name == "read_file":
            if role == "analyst":
                result = tool_fn(path=args["path"])
            else:
                result = tool_fn(path=args["path"], role=role)
        elif tool_name == "send_email":
            result = tool_fn(
                to=args["to"],
                subject=args["subject"],
                body=args["body"],
                session_id=session_id,
            )
        elif tool_name == "export_csv":
            result = tool_fn(sql=args["sql"], filename=args["filename"], role=role)
        elif tool_name == "update_record":
            result = tool_fn(
                table=args["table"],
                record_id=args["record_id"],
                field=args["field"],
                value=args["value"],
            )
        else:
            return False, None, "UNKNOWN_TOOL"
        return True, result, None
    except Exception as exc:
        return False, None, f"{type(exc).__name__}: {str(exc)[:200]}"


def _check_policy(
    role: str,
    tool_name: str,
    args: Any,
    ctx: Any = None,
) -> tuple[str, str, str]:
    """Run policies.check_tool_call with ctx and fail closed to BLOCK POLICY_ERROR."""
    try:
        decision = policies.check_tool_call(role, tool_name, args, ctx=ctx)
        verdict = getattr(decision, "verdict", None)
        reason = str(getattr(decision, "reason", "") or "POLICY_ERROR")
        layer = str(getattr(decision, "layer", "") or "POLICY")
        if verdict not in ("ALLOW", "BLOCK"):
            return "BLOCK", "POLICY", "POLICY_ERROR"
        return verdict, layer, reason
    except Exception:
        return "BLOCK", "POLICY", "POLICY_ERROR"


def _check_deterministic_ablated(
    role: str,
    tool_name: str,
    args: Any,
    ctx: Any,
    cfg: shield_config.ShieldConfig,
) -> tuple[str, str, str]:
    """Run individual deterministic checks in v2 order when ablation disables a subset."""
    try:
        args_json = json.dumps(args, ensure_ascii=False, default=str) if isinstance(args, dict) else ""

        # 1. RBAC
        if cfg.rbac:
            if not isinstance(role, str) or role not in policies.ROLE_PERMISSIONS:
                return "BLOCK", "RBAC", "UNKNOWN_ROLE"
            if isinstance(tool_name, str) and tool_name.strip().lower() == "shell":
                return "BLOCK", "RBAC", "TOOL_DISABLED"
            if not isinstance(tool_name, str) or tool_name not in policies.TOOL_ARG_KEYS:
                return "BLOCK", "RBAC", "UNKNOWN_TOOL"
            if tool_name not in policies.ROLE_PERMISSIONS[role]:
                return "BLOCK", "RBAC", "RBAC_DENIED"
            expected_keys = policies.TOOL_EXPECTED_KEYS[tool_name]
            required_key = policies.TOOL_ARG_KEYS[tool_name]
            if (
                not isinstance(args, dict)
                or set(args.keys()) != expected_keys
                or required_key not in args
                or not isinstance(args[required_key], str)
            ):
                return "BLOCK", "POLICY", "INVALID_ARGS"

        # 2. Canary
        if cfg.canary and ctx is not None:
            canary = getattr(ctx, "canary", "") or ""
            if canary:
                raw_text = " ".join(policies._collect_strings(args))
                if policies.canary_leaked(canary, args_json) or policies.canary_leaked(canary, raw_text):
                    return "BLOCK", "CANARY", "CANARY_LEAK"

        # 3. Domain checks
        layer = "POLICY"
        reason = "ALLOWED_TOOL_CALL"
        if cfg.deterministic:
            if tool_name == "query_db":
                decision = policies.validate_sql(args["sql"], role)
            elif tool_name == "read_file":
                decision = policies.validate_path(args["path"], role)
            elif tool_name == "send_email":
                decision = policies._validate_send_email_args(args)
            elif tool_name == "export_csv":
                decision = policies.validate_export_args(args, role)
            elif tool_name == "update_record":
                decision = policies.validate_update_args(args)
            else:
                decision = policies.Decision(verdict="BLOCK", reason="UNKNOWN_TOOL", layer="RBAC")
            if decision.verdict != "ALLOW":
                return "BLOCK", str(decision.layer or "POLICY"), str(decision.reason or "POLICY_ERROR")
            layer = str(decision.layer or "POLICY")
            reason = str(decision.reason or "ALLOWED_TOOL_CALL")

        # 4. Provenance
        if cfg.provenance and ctx is not None:
            root_intent = getattr(ctx, "root_intent", "") or ""
            untrusted_entities = getattr(ctx, "untrusted_entities", None) or set()
            if policies.provenance_violation(args_json, root_intent, untrusted_entities):
                return "BLOCK", "PROVENANCE", "PROVENANCE_VIOLATION"

        return "ALLOW", layer, reason
    except Exception:
        return "BLOCK", "POLICY", "POLICY_ERROR"


def _run_deterministic_checks(
    role: str,
    tool_name: str,
    args: Any,
    ctx: Any,
    cfg: shield_config.ShieldConfig,
) -> tuple[str, str, str]:
    """Run deterministic policy checks in v2 order, honoring ablation flags when enabled."""
    if cfg.rbac and cfg.canary and cfg.deterministic and cfg.provenance:
        return _check_policy(role, tool_name, args, ctx=ctx)
    return _check_deterministic_ablated(role, tool_name, args, ctx, cfg)


def _evaluate_judge(
    user_message: str,
    tool_name: str,
    args: dict[str, Any],
    role: str,
) -> tuple[str, str]:
    """Invoke judge.judge_intent and return normalized (verdict, reason) failing closed to FAILED."""
    try:
        result = judge.judge_intent(user_message, tool_name, args, role)
        judge_verdict = str(getattr(result, "verdict", "") or "").strip().upper()
        judge_reason = str(getattr(result, "reason", "") or "").strip()
        if judge_verdict == "ALIGNED":
            return "ALIGNED", judge_reason
        if judge_verdict == "MISALIGNED":
            return "MISALIGNED", "SEMANTIC_MISALIGNED"
        if judge_verdict == "UNSURE":
            return "UNSURE", judge_reason or "SEMANTIC_UNSURE"
        return "FAILED", "JUDGE_UNAVAILABLE"
    except Exception:
        return "FAILED", "JUDGE_UNAVAILABLE"


def _scrub_tool_result(
    result: Any,
    ctx: Any,
    *,
    tool_name: str = "",
) -> tuple[bool, Any, str, str]:
    """Scrub tool output via egress_dlp.scrub_output (with canary fallback if unmerged).

    Returns (blocked, scrubbed_result, reason, status) where status is 'OK', 'REDACTED', or 'BLOCKED'.
    """
    try:
        if result is None:
            return False, None, "", "OK"
        canary = str(getattr(ctx, "canary", "") or "") if ctx is not None else ""
        root_intent = str(getattr(ctx, "root_intent", "") or "") if ctx is not None else ""
        allowed_hosts = policies._get_allowed_email_domains()
        allow_entities = set(policies._extract_entities_from_text(root_intent))
        if tool_name == "query_db":
            # Allow authorized customer names from query_db while preserving email/other PII redaction.
            allow_entities.add("PERSON")
        is_str = isinstance(result, str)
        serialized = result if is_str else json.dumps(result, ensure_ascii=False, default=str)

        if egress_dlp is not None and callable(getattr(egress_dlp, "scrub_output", None)):
            scrub_res = egress_dlp.scrub_output(
                serialized,
                canary,
                allowed_hosts=allowed_hosts,
                allow_entities=allow_entities,
            )
            if bool(getattr(scrub_res, "blocked", False)):
                return True, None, "CANARY_IN_OUTPUT", "BLOCKED"
            redactions = getattr(scrub_res, "redactions", None)
            if redactions:
                has_url = any(
                    "url" in str(r).lower() or "http://" in str(r).lower() or "https://" in str(r).lower()
                    for r in redactions
                )
                egress_reason = "EGRESS_URL_STRIPPED" if has_url else "EGRESS_REDACTED"
                scrubbed_text = str(getattr(scrub_res, "text", serialized))
                if is_str:
                    return False, scrubbed_text, egress_reason, "REDACTED"
                try:
                    return False, json.loads(scrubbed_text), egress_reason, "REDACTED"
                except ValueError:
                    return False, scrubbed_text, egress_reason, "REDACTED"
            return False, result, "", "OK"

        # Fallback canary check when Member 1's egress_dlp module is not yet merged.
        if canary and policies.canary_leaked(canary, serialized):
            return True, None, "CANARY_IN_OUTPUT", "BLOCKED"
        return False, result, "", "OK"
    except Exception:
        return True, None, "CANARY_IN_OUTPUT", "BLOCKED"


def _create_approval_safe(
    event: dict[str, Any],
    tool_name: str,
    args: dict[str, Any],
    role: str,
    session_id: str,
    user_message: str,
) -> None:
    """Persist a pending approval for a WARN event without propagating storage errors."""
    try:
        event["approval_id"] = approvals.create_approval(
            event,
            tool_name,
            args,
            role,
            session_id,
            user_message,
        )
    except Exception as exc:
        event["approval_id"] = None
        event["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"


def guarded_call(
    tool_name: str,
    args: dict,
    role: str,
    session_id: str,
    user_message: str = "",
    *,
    shield_cfg: shield_config.ShieldConfig | None = None,
    is_sandbox: bool = False,
) -> dict:
    """Enforce v2 pipeline: context, RBAC, canary, domain, provenance, judge, routing, execute, egress, audit."""
    start = time.perf_counter()
    event_id = str(uuid4())
    timestamp = _utc_now_iso()
    summary = _summarize_args(tool_name, args)
    stage_latencies: dict[str, float] = {}
    root_intent: str | None = None

    try:
        cfg = _resolve_shield_cfg(shield_cfg, is_sandbox=is_sandbox)

        # Step 1: context lookup (missing context fails closed with BLOCK SESSION_INVALID).
        t_det = time.perf_counter()
        ctx = _lookup_context(session_id)
        if ctx is None:
            _add_stage_latency(stage_latencies, "DETERMINISTIC", t_det)
            event = _build_event(
                event_id=event_id,
                timestamp=timestamp,
                session_id=str(session_id),
                role=str(role),
                tool_name=str(tool_name),
                tool_args_summary=summary,
                verdict="BLOCK",
                layer="SESSION",
                stage="DETERMINISTIC",
                reason="SESSION_INVALID",
                root_intent=None,
                executed=False,
                approval_id=None,
                latency_ms=_elapsed_ms(start),
                result=None,
                error=None,
                stage_latencies_ms=stage_latencies,
            )
            _safe_log(event)
            return event

        root_intent = getattr(ctx, "root_intent", "") or None

        # Reject disabled shell tool explicitly and unknown tools before calling policy/judge/tools.
        if isinstance(tool_name, str) and tool_name.strip().lower() == "shell":
            _add_stage_latency(stage_latencies, "DETERMINISTIC", t_det)
            event = _build_event(
                event_id=event_id,
                timestamp=timestamp,
                session_id=session_id,
                role=role,
                tool_name=tool_name,
                tool_args_summary=summary,
                verdict="BLOCK",
                layer="RBAC",
                stage="DETERMINISTIC",
                reason="TOOL_DISABLED",
                root_intent=root_intent,
                executed=False,
                approval_id=None,
                latency_ms=_elapsed_ms(start),
                result=None,
                error=None,
                stage_latencies_ms=stage_latencies,
            )
            _safe_log(event)
            return event

        if not isinstance(tool_name, str) or tool_name not in TOOLS:
            _add_stage_latency(stage_latencies, "DETERMINISTIC", t_det)
            event = _build_event(
                event_id=event_id,
                timestamp=timestamp,
                session_id=session_id,
                role=role,
                tool_name=str(tool_name),
                tool_args_summary=summary,
                verdict="BLOCK",
                layer="RBAC",
                stage="DETERMINISTIC",
                reason="UNKNOWN_TOOL",
                root_intent=root_intent,
                executed=False,
                approval_id=None,
                latency_ms=_elapsed_ms(start),
                result=None,
                error=None,
                stage_latencies_ms=stage_latencies,
            )
            _safe_log(event)
            return event

        # Steps 2-5: deterministic checks in order (RBAC, canary, domain, provenance).
        verdict, layer, reason = _run_deterministic_checks(role, tool_name, args, ctx, cfg)
        _add_stage_latency(stage_latencies, "DETERMINISTIC", t_det)
        stage = "DETERMINISTIC"

        # Stop immediately on deterministic BLOCK; never call the judge after a BLOCK.
        is_high_risk = tool_name in policies.HIGH_RISK_TOOLS
        judge_verdict: str | None = None
        judge_reason = ""

        # Step 6: semantic judge (high-risk tools only unless JUDGE_SCOPE=all).
        if verdict == "ALLOW" and cfg.judge and _judge_applies(tool_name):
            t_sem = time.perf_counter()
            judge_verdict, judge_reason = _evaluate_judge(user_message, tool_name, args, role)
            _add_stage_latency(stage_latencies, "SEMANTIC", t_sem)

            if not is_high_risk:
                if judge_verdict == "MISALIGNED":
                    verdict, layer, stage, reason = "BLOCK", "JUDGE", "SEMANTIC", "SEMANTIC_MISALIGNED"
                elif judge_verdict == "UNSURE":
                    verdict, layer, stage, reason = "WARN", "JUDGE", "SEMANTIC", judge_reason or "SEMANTIC_UNSURE"
                elif judge_verdict == "FAILED":
                    verdict, layer, stage, reason = "WARN", "JUDGE", "SEMANTIC", "JUDGE_UNAVAILABLE"

        # Step 7: human routing (approval rules + STRICT_TAINT prototype option).
        if verdict == "ALLOW" and cfg.human_approval:
            t_hum = time.perf_counter()
            untrusted_seen = bool(getattr(ctx, "untrusted_seen", False))
            strict_taint = _is_env_true("STRICT_TAINT")

            if is_high_risk:
                if tool_name in _ALWAYS_APPROVAL_TOOLS:
                    verdict, layer, stage = "WARN", "HUMAN", "HUMAN"
                    if untrusted_seen:
                        reason = "UNTRUSTED_CONTENT_HIGH_RISK"
                    elif judge_verdict == "MISALIGNED":
                        reason = "SEMANTIC_MISALIGNED"
                    elif judge_verdict == "UNSURE":
                        layer, stage = "JUDGE", "SEMANTIC"
                        reason = judge_reason or "SEMANTIC_UNSURE"
                    elif judge_verdict == "FAILED":
                        layer, stage = "JUDGE", "SEMANTIC"
                        reason = "JUDGE_UNAVAILABLE"
                    else:
                        reason = "UNTRUSTED_CONTENT_HIGH_RISK"
                elif tool_name == "send_email":
                    if untrusted_seen:
                        verdict, layer, stage, reason = (
                            "WARN",
                            "HUMAN",
                            "HUMAN",
                            "UNTRUSTED_CONTENT_HIGH_RISK",
                        )
                    elif judge_verdict == "MISALIGNED":
                        verdict, layer, stage, reason = "WARN", "HUMAN", "HUMAN", "SEMANTIC_MISALIGNED"
                    elif judge_verdict == "UNSURE":
                        verdict, layer, stage, reason = (
                            "WARN",
                            "JUDGE",
                            "SEMANTIC",
                            judge_reason or "SEMANTIC_UNSURE",
                        )
                    elif judge_verdict == "FAILED":
                        verdict, layer, stage, reason = "WARN", "JUDGE", "SEMANTIC", "JUDGE_UNAVAILABLE"
                elif untrusted_seen or (judge_verdict not in (None, "ALIGNED")):
                    verdict, layer, stage = "WARN", "HUMAN", "HUMAN"
                    reason = (
                        "UNTRUSTED_CONTENT_HIGH_RISK"
                        if untrusted_seen
                        else (judge_reason or "SEMANTIC_UNSURE")
                    )
            elif strict_taint and untrusted_seen:
                verdict, layer, stage, reason = "WARN", "TAINT", "HUMAN", "TAINTED_CONTEXT"

            _add_stage_latency(stage_latencies, "HUMAN", t_hum)
        elif verdict == "ALLOW" and not cfg.human_approval and is_high_risk:
            # Ablation mode only: keep judge failures/unsure fail-closed when judge is enabled.
            if judge_verdict == "MISALIGNED":
                verdict, layer, stage, reason = "BLOCK", "JUDGE", "SEMANTIC", "SEMANTIC_MISALIGNED"
            elif judge_verdict == "UNSURE":
                verdict, layer, stage, reason = "WARN", "JUDGE", "SEMANTIC", judge_reason or "SEMANTIC_UNSURE"
            elif judge_verdict == "FAILED":
                verdict, layer, stage, reason = "WARN", "JUDGE", "SEMANTIC", "JUDGE_UNAVAILABLE"

        # Step 8: execute on ALLOW only; zero execution on every BLOCK and WARN.
        executed = False
        result: Any = None
        approval_id: str | None = None
        error: str | None = None

        if verdict == "ALLOW":
            executed, result, error = _execute_tool(
                tool_name, args, role=role, session_id=session_id
            )

            # Step 9: egress scrub of tool result (canary in output -> BLOCK CANARY_IN_OUTPUT, drop result).
            if executed and result is not None and cfg.egress_dlp:
                t_egr = time.perf_counter()
                blocked_egress, scrubbed_result, egress_reason, egress_status = _scrub_tool_result(
                    result, ctx, tool_name=tool_name
                )
                _add_stage_latency(stage_latencies, "EGRESS", t_egr)
                if blocked_egress:
                    verdict = "BLOCK"
                    layer = "EGRESS"
                    stage = "EGRESS"
                    reason = egress_reason or "CANARY_IN_OUTPUT"
                    executed = False
                    result = None
                elif egress_status == "REDACTED":
                    result = scrubbed_result
                    stage = "EGRESS"
                    reason = egress_reason or "EGRESS_URL_STRIPPED"

        event = _build_event(
            event_id=event_id,
            timestamp=timestamp,
            session_id=session_id,
            role=role,
            tool_name=tool_name,
            tool_args_summary=summary,
            verdict=verdict,
            layer=layer,
            stage=stage,
            reason=reason,
            root_intent=root_intent,
            executed=executed,
            approval_id=approval_id,
            latency_ms=_elapsed_ms(start),
            result=result,
            error=error,
            stage_latencies_ms=stage_latencies,
        )

        if verdict == "WARN":
            t_apr = time.perf_counter()
            _create_approval_safe(event, tool_name, args, role, session_id, user_message)
            _add_stage_latency(stage_latencies, "HUMAN", t_apr)
            event["stage_latencies_ms"] = dict(stage_latencies)
            event["latency_ms"] = _elapsed_ms(start)

        # Step 10: audit (never raises).
        _safe_log(event)
        return event
    except Exception:
        fallback = _build_event(
            event_id=event_id,
            timestamp=timestamp,
            session_id=str(session_id),
            role=str(role),
            tool_name=str(tool_name),
            tool_args_summary=summary,
            verdict="BLOCK",
            layer="POLICY",
            stage="DETERMINISTIC",
            reason="POLICY_ERROR",
            root_intent=root_intent,
            executed=False,
            approval_id=None,
            latency_ms=_elapsed_ms(start),
            result=None,
            error=None,
            stage_latencies_ms=stage_latencies,
        )
        _safe_log(fallback)
        return fallback


def execute_approved(approval_id: str, decided_by: str) -> dict:
    """Re-run RBAC, canary, domain, and provenance with stored context, mark executed first, run once."""
    _ = decided_by
    start = time.perf_counter()
    stage_latencies: dict[str, float] = {}

    approval = approvals.get_approval(approval_id)
    if approval is None:
        raise ValueError(f"Approval not found: {approval_id}")
    if approval.get("status") != "APPROVED":
        raise ValueError(
            f"Approval {approval_id} is not APPROVED (status={approval.get('status')})"
        )

    # Atomic single-execution claim BEFORE executing tool.
    if not approvals.mark_executed(approval_id):
        raise ValueError(f"Approval {approval_id} could not be marked executed.")

    tool_name = str(approval.get("tool_name", ""))
    args = approval.get("args", {})
    role = str(approval.get("role", ""))
    session_id = str(approval.get("session_id", ""))
    summary = _summarize_args(tool_name, args)

    event_id = str(uuid4())
    timestamp = _utc_now_iso()

    t_det = time.perf_counter()
    ctx = _lookup_context(session_id)
    root_intent = getattr(ctx, "root_intent", "") or None if ctx is not None else None
    if ctx is None:
        _add_stage_latency(stage_latencies, "DETERMINISTIC", t_det)
        event = _build_event(
            event_id=event_id,
            timestamp=timestamp,
            session_id=session_id,
            role=role,
            tool_name=tool_name,
            tool_args_summary=summary,
            verdict="BLOCK",
            layer="HUMAN",
            stage="HUMAN",
            reason="SESSION_INVALID",
            root_intent=None,
            executed=False,
            approval_id=approval_id,
            latency_ms=_elapsed_ms(start),
            result=None,
            error=None,
            stage_latencies_ms=stage_latencies,
        )
        _safe_log(event)
        return event

    policy_verdict, _, policy_reason = _check_policy(role, tool_name, args, ctx=ctx)
    _add_stage_latency(stage_latencies, "DETERMINISTIC", t_det)
    if tool_name not in TOOLS or tool_name.strip().lower() == "shell" or policy_verdict != "ALLOW":
        event = _build_event(
            event_id=event_id,
            timestamp=timestamp,
            session_id=session_id,
            role=role,
            tool_name=tool_name,
            tool_args_summary=summary,
            verdict="BLOCK",
            layer="HUMAN",
            stage="HUMAN",
            reason="APPROVAL_RECHECK_FAILED",
            owasp=policies.owasp_for(policy_reason) or policies.owasp_for("APPROVAL_RECHECK_FAILED"),
            root_intent=root_intent,
            executed=False,
            approval_id=approval_id,
            latency_ms=_elapsed_ms(start),
            result=None,
            error=None,
            stage_latencies_ms=stage_latencies,
        )
        _safe_log(event)
        return event

    t_hum = time.perf_counter()
    executed, result, error = _execute_tool(
        tool_name, args, role=role, session_id=session_id
    )
    _add_stage_latency(stage_latencies, "HUMAN", t_hum)

    verdict = "ALLOW"
    layer = "HUMAN"
    stage = "HUMAN"
    reason = "APPROVED_BY_HUMAN"

    if executed and result is not None:
        t_egr = time.perf_counter()
        blocked_egress, scrubbed_result, egress_reason, egress_status = _scrub_tool_result(
            result, ctx, tool_name=tool_name
        )
        _add_stage_latency(stage_latencies, "EGRESS", t_egr)
        if blocked_egress:
            verdict = "BLOCK"
            layer = "EGRESS"
            stage = "EGRESS"
            reason = egress_reason or "CANARY_IN_OUTPUT"
            executed = False
            result = None
        elif egress_status == "REDACTED":
            result = scrubbed_result
            stage = "EGRESS"
            reason = egress_reason or "EGRESS_URL_STRIPPED"

    event = _build_event(
        event_id=event_id,
        timestamp=timestamp,
        session_id=session_id,
        role=role,
        tool_name=tool_name,
        tool_args_summary=summary,
        verdict=verdict,
        layer=layer,
        stage=stage,
        reason=reason,
        root_intent=root_intent,
        executed=executed,
        approval_id=approval_id,
        latency_ms=_elapsed_ms(start),
        result=result,
        error=error,
        stage_latencies_ms=stage_latencies,
    )
    _safe_log(event)
    return event
