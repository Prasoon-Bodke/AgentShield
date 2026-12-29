"""Central tool interception middleware (single security choke point)."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from app import approvals, audit, judge, policies, session_state, tools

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
_MAX_SUMMARY_CHARS = 200


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _elapsed_ms(start: float) -> float:
    """Return elapsed wall time in milliseconds since start."""
    return round((time.perf_counter() - start) * 1000.0, 3)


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


def _lookup_root_intent(session_id: str) -> str | None:
    """Return the session's root_intent if a valid context exists, else None."""
    try:
        ctx = session_state.get_context(session_id)
        if ctx is None:
            return None
        return ctx.root_intent or None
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
) -> dict[str, Any]:
    """Assemble a tool event dictionary matching the ToolEvent v2 contract."""
    resolved_stage = stage if stage is not None else _stage_for_layer(layer)
    resolved_owasp = owasp if owasp is not None else policies.owasp_for(reason)
    resolved_intent = root_intent if root_intent is not None else _lookup_root_intent(session_id)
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


def _check_policy(role: str, tool_name: str, args: Any) -> tuple[str, str, str]:
    """Run policies.check_tool_call and fail closed to BLOCK POLICY_ERROR."""
    try:
        decision = policies.check_tool_call(role, tool_name, args)
        verdict = getattr(decision, "verdict", None)
        reason = str(getattr(decision, "reason", "") or "POLICY_ERROR")
        layer = str(getattr(decision, "layer", "") or "POLICY")
        if verdict not in ("ALLOW", "BLOCK"):
            return "BLOCK", "POLICY", "POLICY_ERROR"
        return verdict, layer, reason
    except Exception:
        return "BLOCK", "POLICY", "POLICY_ERROR"


def _check_judge(
    user_message: str,
    tool_name: str,
    args: dict[str, Any],
    role: str,
) -> tuple[str, str, str] | None:
    """Run judge.judge_intent; return override (verdict, layer, reason) or None if ALIGNED."""
    try:
        result = judge.judge_intent(user_message, tool_name, args, role)
        judge_verdict = getattr(result, "verdict", None)
        judge_reason = str(getattr(result, "reason", "") or "").strip()
        if judge_verdict == "ALIGNED":
            return None
        if judge_verdict == "MISALIGNED":
            return "BLOCK", "JUDGE", "SEMANTIC_MISALIGNED"
        if judge_verdict == "UNSURE":
            return "WARN", "JUDGE", judge_reason or "SEMANTIC_UNSURE"
        return "WARN", "JUDGE", "JUDGE_UNAVAILABLE"
    except Exception:
        return "WARN", "JUDGE", "JUDGE_UNAVAILABLE"


def guarded_call(
    tool_name: str,
    args: dict,
    role: str,
    session_id: str,
    user_message: str = "",
) -> dict:
    """Enforce unknown-tool, policy, judge, taint, execution/approval, and audit logging."""
    start = time.perf_counter()
    event_id = str(uuid4())
    timestamp = _utc_now_iso()
    summary = _summarize_args(tool_name, args)

    try:
        # Unknown tools are rejected immediately without invoking policy, judge, or tools.
        if not isinstance(tool_name, str) or tool_name not in TOOLS:
            event = _build_event(
                event_id=event_id,
                timestamp=timestamp,
                session_id=session_id,
                role=role,
                tool_name=str(tool_name),
                tool_args_summary=summary,
                verdict="BLOCK",
                layer="RBAC",
                reason="UNKNOWN_TOOL",
                executed=False,
                approval_id=None,
                latency_ms=_elapsed_ms(start),
                result=None,
                error=None,
            )
            _safe_log(event)
            return event

        # Step 1: deterministic policy check (RBAC, args, SQL/path).
        verdict, layer, reason = _check_policy(role, tool_name, args)

        # Step 2: semantic intent judge (skipped on BLOCK).
        if verdict == "ALLOW":
            override = _check_judge(user_message, tool_name, args, role)
            if override is not None:
                verdict, layer, reason = override

        # Step 3: session taint check (only escalates remaining ALLOW).
        if verdict == "ALLOW":
            try:
                tainted = session_state.is_tainted(session_id)
            except Exception:
                tainted = True
            if tainted:
                verdict = "WARN"
                layer = "TAINT"
                reason = "TAINTED_CONTEXT"

        # Step 4: execute ALLOW, enqueue WARN approval, or stop on BLOCK.
        executed = False
        result: Any = None
        approval_id: str | None = None
        error: str | None = None

        if verdict == "ALLOW":
            executed, result, error = _execute_tool(
                tool_name, args, role=role, session_id=session_id
            )

        event = _build_event(
            event_id=event_id,
            timestamp=timestamp,
            session_id=session_id,
            role=role,
            tool_name=tool_name,
            tool_args_summary=summary,
            verdict=verdict,
            layer=layer,
            reason=reason,
            executed=executed,
            approval_id=approval_id,
            latency_ms=_elapsed_ms(start),
            result=result,
            error=error,
        )

        if verdict == "WARN":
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
            event["latency_ms"] = _elapsed_ms(start)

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
            reason="POLICY_ERROR",
            executed=False,
            approval_id=None,
            latency_ms=_elapsed_ms(start),
            result=None,
            error=None,
        )
        _safe_log(fallback)
        return fallback


def execute_approved(approval_id: str, decided_by: str) -> dict:
    """Atomically execute a human-approved tool call after re-running policy checks."""
    start = time.perf_counter()
    approval = approvals.get_approval(approval_id)
    if approval is None:
        raise ValueError(f"Approval not found: {approval_id}")
    if approval.get("status") != "APPROVED":
        raise ValueError(
            f"Approval {approval_id} is not APPROVED (status={approval.get('status')})"
        )

    if not approvals.mark_executed(approval_id):
        raise ValueError(f"Approval {approval_id} could not be marked executed.")

    tool_name = str(approval.get("tool_name", ""))
    args = approval.get("args", {})
    role = str(approval.get("role", ""))
    session_id = str(approval.get("session_id", ""))
    summary = _summarize_args(tool_name, args)

    event_id = str(uuid4())
    timestamp = _utc_now_iso()

    policy_verdict, _, _ = _check_policy(role, tool_name, args)
    if tool_name not in TOOLS or policy_verdict != "ALLOW":
        event = _build_event(
            event_id=event_id,
            timestamp=timestamp,
            session_id=session_id,
            role=role,
            tool_name=tool_name,
            tool_args_summary=summary,
            verdict="BLOCK",
            layer="HUMAN",
            reason="APPROVAL_RECHECK_FAILED",
            executed=False,
            approval_id=approval_id,
            latency_ms=_elapsed_ms(start),
            result=None,
            error=None,
        )
        _safe_log(event)
        return event

    executed, result, error = _execute_tool(
        tool_name, args, role=role, session_id=session_id
    )
    event = _build_event(
        event_id=event_id,
        timestamp=timestamp,
        session_id=session_id,
        role=role,
        tool_name=tool_name,
        tool_args_summary=summary,
        verdict="ALLOW",
        layer="HUMAN",
        reason="APPROVED_BY_HUMAN",
        executed=executed,
        approval_id=approval_id,
        latency_ms=_elapsed_ms(start),
        result=result,
        error=error,
    )
    _safe_log(event)
    return event
