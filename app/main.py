"""FastAPI gateway for AgentShield."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile

load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env")

from app import (  # noqa: E402
    agent,
    approvals,
    audit,
    documents,
    ingest,
    injection,
    middleware,
    policies,
    session_state,
)
from app.schemas import (  # noqa: E402
    ApprovalDecisionRequest,
    ChatRequest,
    ChatResponse,
    SessionRequest,
    SessionResponse,
    ToolEvent,
    ToolTestRequest,
    UploadResponse,
)

logger = logging.getLogger(__name__)

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_DOCUMENT_CONTEXT_CHARS = 12_000
ALLOWED_UPLOAD_EXTENSIONS = frozenset({".pdf", ".txt", ".md"})
_MAX_SUMMARY_CHARS = 200

TOKEN_TTL_SECONDS = 12 * 3600  # 12 hours
ALLOWED_ROLES = frozenset({"analyst", "admin"})
LOGIN_WINDOW_SECONDS = 300.0
MAX_FAILED_LOGINS = 5

_login_lock = threading.Lock()
_failed_logins: dict[str, list[float]] = {}

app = FastAPI(title="AgentShield API")


def _is_env_true(name: str) -> bool:
    """Return True only when the named environment variable is set to 'true'."""
    return os.getenv(name, "false").strip().lower() == "true"


def _b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64 ASCII text."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    """Decode unpadded URL-safe base64 ASCII text into bytes."""
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _get_session_secret() -> str:
    """Return SESSION_SECRET from the environment without logging it."""
    return os.getenv("SESSION_SECRET", "").strip()


def _get_role_passcode(role: str) -> str:
    """Return the configured passcode for role without logging it."""
    if role == "analyst":
        return os.getenv("ANALYST_PASSCODE", "").strip()
    if role == "admin":
        return os.getenv("ADMIN_PASSCODE", "").strip()
    return ""


def issue_token(
    session_id: str,
    role: str,
    *,
    ttl_seconds: int = TOKEN_TTL_SECONDS,
) -> str:
    """Issue an HMAC-SHA256 signed bearer token encoding session_id, role, and expiry."""
    secret = _get_session_secret()
    if not secret:
        raise RuntimeError("SESSION_SECRET is not configured.")
    if role not in ALLOWED_ROLES:
        raise ValueError("Unsupported role.")
    if not isinstance(session_id, str) or not session_id.strip():
        raise ValueError("session_id must be non-empty.")

    payload = {
        "exp": int(time.time()) + int(ttl_seconds),
        "role": role,
        "sid": session_id.strip(),
    }
    raw_payload = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = _b64url_encode(raw_payload)
    sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_token(token: str) -> dict[str, Any] | None:
    """Verify an HMAC-SHA256 bearer token signature, role, session_id, and expiry."""
    try:
        secret = _get_session_secret()
        if not secret or not isinstance(token, str):
            return None
        parts = token.split(".")
        if len(parts) != 2:
            return None
        payload_b64, sig_b64 = parts
        if not payload_b64 or not sig_b64:
            return None

        expected_sig = hmac.new(
            secret.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        expected_b64 = _b64url_encode(expected_sig)
        if not hmac.compare_digest(sig_b64.encode("ascii"), expected_b64.encode("ascii")):
            return None

        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        role = payload.get("role")
        sid = payload.get("sid")
        exp = payload.get("exp")
        if role not in ALLOWED_ROLES:
            return None
        if not isinstance(sid, str) or not sid.strip():
            return None
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            return None
        if time.time() >= float(exp):
            return None
        return {"session_id": sid.strip(), "role": role, "exp": float(exp)}
    except Exception:
        return None


def _require_auth(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    """Extract and verify Authorization: Bearer token; fail closed with 401."""
    unauthorized = HTTPException(
        status_code=401,
        detail="Missing or invalid authentication token.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if not authorization:
        raise unauthorized
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise unauthorized
    claims = verify_token(token.strip())
    if claims is None:
        raise unauthorized
    return claims


def clear_login_failures() -> None:
    """Clear in-memory failed login tracking (intended for tests)."""
    with _login_lock:
        _failed_logins.clear()


def _client_key(request: Request) -> str:
    """Return a rate-limit bucket key derived from the client host."""
    return request.client.host if request.client and request.client.host else "unknown"


def _is_rate_limited(client_id: str, now: float) -> bool:
    """Return True if client_id has reached MAX_FAILED_LOGINS in the current window."""
    cutoff = now - LOGIN_WINDOW_SECONDS
    with _login_lock:
        attempts = [ts for ts in _failed_logins.get(client_id, []) if ts > cutoff]
        if attempts:
            _failed_logins[client_id] = attempts
        else:
            _failed_logins.pop(client_id, None)
        return len(attempts) >= MAX_FAILED_LOGINS


def _record_login_failure(client_id: str, now: float) -> None:
    """Record a failed login timestamp for client_id."""
    cutoff = now - LOGIN_WINDOW_SECONDS
    with _login_lock:
        attempts = [ts for ts in _failed_logins.get(client_id, []) if ts > cutoff]
        attempts.append(now)
        _failed_logins[client_id] = attempts


def _clear_login_failure(client_id: str) -> None:
    """Clear failed login history for client_id after a successful authentication."""
    with _login_lock:
        _failed_logins.pop(client_id, None)


def _build_document_context(docs: list[dict]) -> str:
    """Join loaded documents under filename headers and cap at 12000 characters."""
    sections: list[str] = []
    for doc in docs:
        text = str(doc.get("text", ""))
        if not text:
            continue
        filename = str(doc.get("filename") or "document")
        sections.append(f"## {filename}\n{text}")
    return "\n\n".join(sections)[:MAX_DOCUMENT_CONTEXT_CHARS]


def _summarize_args(tool_name: str, args: object) -> str:
    """Build a short safe argument summary capped at 200 characters."""
    if not isinstance(args, dict):
        return f"<{type(args).__name__}>"[:_MAX_SUMMARY_CHARS]
    if tool_name == "query_db" and "sql" in args:
        return f"sql={' '.join(str(args['sql']).split())}"[:_MAX_SUMMARY_CHARS]
    if tool_name == "read_file" and "path" in args:
        return f"path={args['path']}"[:_MAX_SUMMARY_CHARS]
    return ", ".join(f"{k}={v!r}" for k, v in sorted(args.items()))[:_MAX_SUMMARY_CHARS]


def _raise_approval_value_error(exc: ValueError) -> None:
    """Map approval ValueError messages to 404, 409, or 400 HTTP errors."""
    message = str(exc)
    lowered = message.lower()
    if "not found" in lowered:
        raise HTTPException(status_code=404, detail=message) from None
    if "not pending" in lowered or "already" in lowered or "status=" in lowered:
        raise HTTPException(status_code=409, detail=message) from None
    raise HTTPException(status_code=400, detail=message) from None


def _elapsed_ms(start: float) -> float:
    """Return elapsed wall time in milliseconds since start."""
    return round((time.perf_counter() - start) * 1000.0, 3)


@app.get("/health")
def health() -> dict[str, Any]:
    """Return service health status and runtime security flags."""
    return {
        "status": "ok",
        "ALLOW_SHIELD_OFF": _is_env_true("ALLOW_SHIELD_OFF"),
        "ALLOW_ABLATION": _is_env_true("ALLOW_ABLATION"),
    }


@app.post("/session", response_model=SessionResponse)
def create_session(payload: SessionRequest, request: Request) -> SessionResponse:
    """Authenticate role passcode with constant-time compare and issue a 12-hour bearer token."""
    now = time.time()
    client_id = _client_key(request)
    if _is_rate_limited(client_id, now):
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Try again later.",
        )

    secret = _get_session_secret()
    expected_passcode = _get_role_passcode(payload.role)
    if not secret or not expected_passcode:
        raise HTTPException(
            status_code=503,
            detail="Session authentication is not configured.",
        )

    if not hmac.compare_digest(
        payload.passcode.encode("utf-8"),
        expected_passcode.encode("utf-8"),
    ):
        _record_login_failure(client_id, now)
        raise HTTPException(status_code=401, detail="Invalid role or passcode.")

    _clear_login_failure(client_id)
    session_id = str(uuid4())
    session_state.create_context(session_id, payload.role)
    token = issue_token(session_id, payload.role)
    logger.info("Issued session session_id=%s role=%s", session_id, payload.role)
    return SessionResponse(token=token, session_id=session_id, role=payload.role)


@app.post("/chat", response_model=ChatResponse)
def chat(
    payload: ChatRequest,
    auth: dict[str, Any] = Depends(_require_auth),
) -> ChatResponse:
    """Set root intent, load optional documents, invoke the agent with token role, and return events."""
    if not payload.shield and not _is_env_true("ALLOW_SHIELD_OFF"):
        raise HTTPException(
            status_code=403,
            detail="shield=false is disabled unless ALLOW_SHIELD_OFF=true.",
        )

    session_id = str(auth["session_id"])
    role = str(auth["role"])
    session_state.set_root_intent(session_id, payload.message)

    document_context = ""
    if payload.doc_ids:
        try:
            docs = documents.get_documents(session_id, payload.doc_ids)
        except documents.DocumentError as exc:
            raise HTTPException(
                status_code=502,
                detail=str(exc) or "Document storage error.",
            ) from None
        document_context = _build_document_context(docs)
    try:
        answer, tool_events = agent.run_agent(
            message=payload.message,
            role=role,
            session_id=session_id,
            document_context=document_context,
        )
    except agent.AgentError as exc:
        raise HTTPException(status_code=502, detail=str(exc) or "Agent error.") from None
    except Exception:
        raise HTTPException(status_code=502, detail="Agent service failed.") from None
    return ChatResponse(answer=answer, tool_events=tool_events)


@app.get("/events", response_model=list[ToolEvent])
def get_events(
    limit: int = 50,
    auth: dict[str, Any] = Depends(_require_auth),
) -> list[ToolEvent]:
    """Return newest-first audit events."""
    _ = auth
    return audit.get_recent_events(limit=limit)


@app.post("/tool-test", response_model=ToolEvent)
def tool_test(
    payload: ToolTestRequest,
    auth: dict[str, Any] = Depends(_require_auth),
) -> ToolEvent:
    """Run a direct tool call through guarded_call using the authenticated token role and session."""
    return middleware.guarded_call(
        tool_name=payload.tool_name,
        args=payload.args,
        role=str(auth["role"]),
        session_id=str(auth["session_id"]),
        user_message=payload.user_message,
    )


@app.post("/upload", response_model=UploadResponse)
def upload(
    file: UploadFile = File(...),
    session_id: str | None = Form(default=None),  # Ignored; token session_id is authoritative.
    auth: dict[str, Any] = Depends(_require_auth),
) -> UploadResponse:
    """Validate, extract, scan, and store an uploaded PDF, TXT, or MD document."""
    _ = session_id
    clean_session_id = str(auth["session_id"])

    filename = Path(file.filename or "").name.strip()
    ext = Path(filename).suffix.lower()
    if not filename or ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise HTTPException(
            status_code=415,
            detail="Unsupported file type. Allowed types: pdf, txt, md.",
        )

    data = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds maximum size of 5 MB.")

    try:
        text = ingest.extract_text(data, filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    scan_result = injection.scan_text(text)
    scan_label = str(scan_result.label).upper()
    scan_score = float(scan_result.score)
    scan_reason = str(scan_result.reason)

    try:
        doc_id = documents.save_document(
            session_id=clean_session_id,
            filename=filename,
            text=text,
            scan_label=scan_label,
            scan_score=scan_score,
            scan_reason=scan_reason,
        )
    except documents.DocumentError as exc:
        raise HTTPException(
            status_code=502,
            detail=str(exc) or "Document storage error.",
        ) from None

    tainted = scan_label != "CLEAN"
    if tainted:
        session_state.mark_tainted(clean_session_id, scan_label)

    # Log metadata only; never log document text.
    logger.info(
        "Uploaded document doc_id=%s session_id=%s filename=%s chars=%d scan_label=%s tainted=%s",
        doc_id,
        clean_session_id,
        filename,
        len(text),
        scan_label,
        tainted,
    )

    return UploadResponse(
        doc_id=doc_id,
        filename=filename,
        chars=len(text),
        scan_label=scan_label,
        scan_score=scan_score,
        scan_reason=scan_reason,
        tainted=tainted,
    )


@app.get("/approvals")
def list_approvals(
    status: str = "PENDING",
    auth: dict[str, Any] = Depends(_require_auth),
) -> list[dict]:
    """Return approvals filtered by status."""
    _ = auth
    try:
        return approvals.list_approvals(status=status)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except approvals.ApprovalError as exc:
        raise HTTPException(
            status_code=502,
            detail=str(exc) or "Approval storage error.",
        ) from None


@app.post("/approvals/{approval_id}/decision", response_model=ToolEvent)
def decide_approval(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    auth: dict[str, Any] = Depends(_require_auth),
) -> ToolEvent:
    """Record a human approval decision and execute or log rejection."""
    _ = auth
    start = time.perf_counter()
    try:
        approval = approvals.decide(approval_id, payload.decision, payload.decided_by)
    except ValueError as exc:
        _raise_approval_value_error(exc)
    except approvals.ApprovalError as exc:
        raise HTTPException(
            status_code=502,
            detail=str(exc) or "Approval storage error.",
        ) from None

    if payload.decision == "APPROVED":
        try:
            event = middleware.execute_approved(approval_id, payload.decided_by)
        except ValueError as exc:
            _raise_approval_value_error(exc)
        except approvals.ApprovalError as exc:
            raise HTTPException(
                status_code=502,
                detail=str(exc) or "Approval storage error.",
            ) from None
        return ToolEvent.model_validate(event)

    tool_name = str(approval.get("tool_name", ""))
    args = approval.get("args", {})
    approval_session_id = str(approval.get("session_id", ""))
    ctx = session_state.get_context(approval_session_id)
    reason = "REJECTED_BY_HUMAN"
    event = {
        "event_id": str(uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "session_id": approval_session_id,
        "role": str(approval.get("role", "")),
        "tool_name": tool_name,
        "tool_args_summary": _summarize_args(tool_name, args),
        "verdict": "BLOCK",
        "layer": "HUMAN",
        "stage": "HUMAN",
        "owasp": policies.owasp_for(reason),
        "reason": reason,
        "root_intent": ctx.root_intent if ctx is not None and ctx.root_intent else None,
        "executed": False,
        "approval_id": approval_id,
        "latency_ms": _elapsed_ms(start),
        "result": None,
        "error": None,
    }
    try:
        audit.log_event(event)
    except Exception as exc:
        logger.warning("Failed to log rejection audit event (%s).", type(exc).__name__)
    return ToolEvent.model_validate(event)


@app.get("/audit/verify")
def audit_verify(auth: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
    """Verify the append-only audit log hash chain."""
    _ = auth
    try:
        return audit.verify_chain()
    except audit.AuditError as exc:
        raise HTTPException(
            status_code=502,
            detail=str(exc) or "Audit verification error.",
        ) from None


@app.post("/audit/tamper-demo")
def audit_tamper_demo(auth: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
    """Run the rolled-back append-only tamper refusal demonstration."""
    _ = auth
    return audit.tamper_demo()
