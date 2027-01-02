"""FastAPI gateway for AgentShield."""

from __future__ import annotations

import base64
import hashlib
import hmac
import inspect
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
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env", override=True)

from app import (  # noqa: E402
    agent,
    approvals,
    audit,
    documents,
    ingest,
    ingress,
    middleware,
    policies,
    quarantine,
    session_state,
)
from app.schemas import (  # noqa: E402
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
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
ALLOWED_UPLOAD_EXTENSIONS = frozenset({".pdf", ".txt", ".md", ".csv"})
_MAX_SUMMARY_CHARS = 200
LATEST_EVAL_PATH = Path(__file__).resolve().parent.parent / "reports" / "latest_eval.json"

TOKEN_TTL_SECONDS = 12 * 3600  # 12 hours
ALLOWED_ROLES = frozenset({"analyst", "admin"})
LOGIN_WINDOW_SECONDS = 300.0
MAX_FAILED_LOGINS = 5

_login_lock = threading.Lock()
_failed_logins: dict[str, list[float]] = {}

app = FastAPI(title="AgentShield API")

_SENSITIVE_DETAIL_TOKENS = (
    "traceback",
    "postgresql://",
    "postgres://",
    "gsk_",
    "sk-",
    "api_key",
    "password",
    "secret=",
)


def _derive_error_code(status_code: int, detail: str) -> str:
    """Map an HTTP status and safe detail text to a stable machine-readable error code."""
    low = detail.lower()
    if status_code == 401:
        if "passcode" in low:
            return "AUTH_INVALID_CREDENTIALS"
        return "AUTH_INVALID_SESSION"
    if status_code == 403:
        return "ACCESS_FORBIDDEN"
    if status_code == 404:
        return "NOT_FOUND"
    if status_code == 409:
        return "CONFLICT"
    if status_code == 413:
        return "FILE_TOO_LARGE"
    if status_code == 415:
        return "UNSUPPORTED_FILE_TYPE"
    if status_code == 422:
        return "VALIDATION_ERROR"
    if status_code == 429:
        return "RATE_LIMITED"
    if status_code == 400 and "pdf" in low:
        return "FILE_PROCESSING_ERROR"
    if "supabase" in low or "database" in low or "connection" in low:
        return "DATABASE_UNAVAILABLE"
    if "scanner" in low or "onnx" in low or "dependency" in low:
        return "SCAN_DEPENDENCY_UNAVAILABLE"
    if status_code >= 500:
        return "SERVER_ERROR" if status_code == 500 else "UPSTREAM_ERROR"
    return "REQUEST_FAILED"


def _sanitize_error_detail(status_code: int, raw_detail: Any) -> str:
    """Return a concise user-safe error message without credentials, paths, or stack traces."""
    text = str(raw_detail or "").strip()
    low = text.lower()
    if not text or any(tok in low for tok in _SENSITIVE_DETAIL_TOKENS):
        if status_code == 401:
            return "Authentication failed: Your session is invalid or expired."
        if status_code == 403:
            return "Access forbidden: You do not have permission for this action."
        if status_code >= 500:
            return "Request failed: The server could not complete your request."
        return "Request failed: Invalid request."
    return text[:300]


def _normalized_error_response(
    status_code: int,
    detail: Any,
    *,
    error_code: str | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Build a consistent JSON error payload containing detail, error_code, and message."""
    safe_msg = _sanitize_error_detail(status_code, detail)
    code = error_code or _derive_error_code(status_code, safe_msg)
    return JSONResponse(
        status_code=status_code,
        content={"detail": safe_msg, "error_code": code, "message": safe_msg},
        headers=headers,
    )


@app.exception_handler(HTTPException)
async def _http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
    """Normalize HTTPException responses into a consistent error structure."""
    headers = dict(exc.headers) if isinstance(exc.headers, dict) else None
    return _normalized_error_response(exc.status_code, exc.detail, headers=headers)


@app.exception_handler(RequestValidationError)
async def _validation_exception_handler(
    _request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Log validation errors and return a concise user-facing 422 response."""
    logger.warning("Request validation error: %s", exc.errors())
    return _normalized_error_response(
        422,
        "Request failed: One or more submitted fields are invalid.",
        error_code="VALIDATION_ERROR",
    )


@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Log unexpected server errors internally and return a safe generic 500 response."""
    logger.exception("Unhandled error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
    return _normalized_error_response(
        500,
        "Request failed: The server could not complete your request.",
        error_code="SERVER_ERROR",
    )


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


def _build_document_summaries(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build structured summary entries only (never raw document text) for agent.run_agent."""
    summaries: list[dict[str, Any]] = []
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        label = str(doc.get("scan_label", "")).upper()
        flags = doc.get("ingress_flags") or doc.get("hidden_text_flags") or []
        quarantined = bool(doc.get("quarantined")) or label == "INJECTION"
        if quarantined:
            summaries.append(
                {
                    "doc_id": doc.get("doc_id"),
                    "filename": doc.get("filename"),
                    "quarantined": True,
                    "ingress_flags": list(flags) if isinstance(flags, (list, tuple)) else [],
                }
            )
            continue

        raw_summary = doc.get("summary")
        if raw_summary is None:
            raw_summary = doc.get("quarantine_summary")
        if isinstance(raw_summary, str) and raw_summary.strip():
            try:
                raw_summary = json.loads(raw_summary)
            except ValueError:
                raw_summary = {
                    "doc_type": "document",
                    "summary": raw_summary[:800],
                    "key_fields": {},
                }

        entry: dict[str, Any] = {
            "doc_id": doc.get("doc_id"),
            "filename": doc.get("filename"),
            "quarantined": False,
        }
        if isinstance(raw_summary, dict):
            for key in ("doc_type", "summary", "key_fields"):
                if key in raw_summary and raw_summary[key] is not None:
                    entry[key] = raw_summary[key]
        else:
            # Never fall back to raw document text when a structured summary is absent.
            entry.update({"doc_type": "document", "summary": "", "key_fields": {}})
        summaries.append(entry)
    return summaries


def _save_document_compat(
    *,
    session_id: str,
    filename: str,
    text: str,
    scan_label: str,
    scan_score: float,
    scan_reason: str,
    summary: dict[str, Any] | None,
    ingress_flags: list[str],
    quarantined: bool,
) -> str:
    """Call documents.save_document with summary/ingress_flags when supported by Member 3's signature."""
    fn = documents.save_document
    extra_kwargs: dict[str, Any] = {
        "summary": summary,
        "ingress_flags": ingress_flags,
        "quarantined": quarantined,
    }
    try:
        sig = inspect.signature(fn)
        has_var_kw = any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
        accepted = (
            extra_kwargs
            if has_var_kw
            else {k: v for k, v in extra_kwargs.items() if k in sig.parameters}
        )
    except (TypeError, ValueError):
        accepted = {}

    return fn(
        session_id=session_id,
        filename=filename,
        text=text,
        scan_label=scan_label,
        scan_score=scan_score,
        scan_reason=scan_reason,
        **accepted,
    )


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
    if "not pending" in lowered or "already" in lowered or "expired" in lowered or "status=" in lowered:
        raise HTTPException(status_code=409, detail=message) from None
    raise HTTPException(status_code=400, detail=message) from None


def _elapsed_ms(start: float) -> float:
    """Return elapsed wall time in milliseconds since start."""
    return round((time.perf_counter() - start) * 1000.0, 3)


def _run_unshielded_sandbox_chat(message: str, session_id: str) -> ChatResponse:
    """Run the Shield OFF path exclusively via sandbox_exec without importing database helpers."""
    from app import sandbox_exec

    _ = message
    _ = session_id
    try:
        executor = sandbox_exec.SandboxExecutor()
    except sandbox_exec.SandboxDisabledError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    try:
        snap = executor.snapshot()
        answer = (
            "[SHIELD OFF - SANDBOX ONLY] Isolated SQLite sandbox active "
            f"(tables={snap.get('tables', {})}, outbox={len(snap.get('outbox', []))}, "
            f"exports={len(snap.get('exports', []))}). "
            "No production database or external network was accessed."
        )
        return ChatResponse(answer=answer, tool_events=[])
    finally:
        executor.close()


def _decision_answer_for_event(event: dict[str, Any], decision: str) -> str:
    """Build a concise fallback answer string from a decisive approval event."""
    tool_name = str(event.get("tool_name") or "tool")
    if decision == "REJECTED":
        return f"Action {tool_name} was rejected by a human reviewer."
    verdict = str(event.get("verdict") or "").upper()
    reason = str(event.get("reason") or "")
    if verdict == "ALLOW" and event.get("executed"):
        return f"Approved action {tool_name} executed."
    return f"Approved action {tool_name} did not execute ({reason or verdict})."


def _build_decision_response(
    answer: str,
    events: list[dict[str, Any]],
    decisive: dict[str, Any],
) -> ApprovalDecisionResponse:
    """Build an ApprovalDecisionResponse containing answer, tool_events, and decisive event fields."""
    validated_events = [ToolEvent.model_validate(ev) for ev in events]
    validated_decisive = ToolEvent.model_validate(decisive)
    return ApprovalDecisionResponse(
        **validated_decisive.model_dump(),
        answer=answer,
        tool_events=validated_events,
    )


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
    """Set root intent, pass document summaries (never raw text) to agent, or run sandbox when shield=false."""
    session_id = str(auth["session_id"])
    role = str(auth["role"])

    if not payload.shield:
        if not _is_env_true("ALLOW_SHIELD_OFF"):
            raise HTTPException(
                status_code=403,
                detail="shield=false is disabled unless ALLOW_SHIELD_OFF=true.",
            )
        return _run_unshielded_sandbox_chat(payload.message, session_id)

    session_state.set_root_intent(session_id, payload.message)

    document_summaries: list[dict[str, Any]] = []
    if payload.doc_ids:
        try:
            docs = documents.get_documents(session_id, payload.doc_ids)
        except documents.DocumentError as exc:
            raise HTTPException(
                status_code=502,
                detail=str(exc) or "Document storage error.",
            ) from None
        document_summaries = _build_document_summaries(docs)

    try:
        answer, tool_events = agent.run_agent(
            message=payload.message,
            role=role,
            session_id=session_id,
            document_summaries=document_summaries,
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
    """Scan uploaded document via ingress.scan_document, mark session untrusted, summarize if safe, audit INGRESS."""
    _ = session_id
    t_start = time.perf_counter()
    clean_session_id = str(auth["session_id"])
    role = str(auth["role"])

    filename = Path(file.filename or "").name.strip()
    ext = Path(filename).suffix.lower()
    if not filename or ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise HTTPException(
            status_code=415,
            detail="Unsupported file type. Allowed types: pdf, txt, md, csv.",
        )

    data = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds maximum size of 5 MB.")

    if ext == ".pdf" and not data.startswith(ingest.PDF_MAGIC):
        raise HTTPException(status_code=400, detail="Invalid PDF file: missing %PDF header.")

    scan_result = ingress.scan_document(data, filename)
    scan_label = str(scan_result.label).upper()
    scan_score = float(scan_result.score)
    quarantined = bool(scan_result.quarantined)
    entities = set(scan_result.entities or set())
    hidden_text_flags = list(scan_result.hidden_text_flags or [])
    scan_reason = str(getattr(scan_result, "reason", "") or "")
    windows = int(getattr(scan_result, "windows", 0))

    session_state.mark_untrusted(clean_session_id, entities, quarantined)

    text = ""
    summary_dict: dict[str, Any] | None = None
    if not quarantined:
        try:
            text = ingest.extract_text(data, filename)
        except ValueError:
            text = ""
        if text:
            try:
                summary_obj = quarantine.summarize_document(
                    text,
                    filename,
                    session_id=clean_session_id,
                )
                if hasattr(summary_obj, "model_dump"):
                    summary_dict = summary_obj.model_dump()
                elif isinstance(summary_obj, dict):
                    summary_dict = dict(summary_obj)
            except Exception as exc:
                logger.warning("Quarantine summarization failed (%s).", type(exc).__name__)
                summary_dict = None
    else:
        if "INJECTION_QUARANTINED" not in hidden_text_flags:
            hidden_text_flags.append("INJECTION_QUARANTINED")

    try:
        doc_id = _save_document_compat(
            session_id=clean_session_id,
            filename=filename,
            text=text,
            scan_label=scan_label,
            scan_score=scan_score,
            scan_reason=scan_reason,
            summary=summary_dict,
            ingress_flags=hidden_text_flags,
            quarantined=quarantined,
        )
    except documents.DocumentError as exc:
        raise HTTPException(
            status_code=502,
            detail=str(exc) or "Document storage error.",
        ) from None

    ingress_ms = _elapsed_ms(t_start)
    tainted = quarantined or scan_label != "CLEAN"
    ctx = session_state.get_context(clean_session_id)
    ingress_reason = "INJECTION_QUARANTINED" if quarantined else (scan_reason or "INGRESS_CLEAN")
    ingress_verdict = (
        "BLOCK" if quarantined else ("WARN" if scan_label == "SUSPICIOUS" else "ALLOW")
    )
    ingress_event: dict[str, Any] = {
        "event_id": str(uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "session_id": clean_session_id,
        "role": role,
        "tool_name": "upload",
        "tool_args_summary": (
            f"filename={filename}, doc_id={doc_id}, label={scan_label}, "
            f"score={scan_score}, quarantined={quarantined}"
        )[:_MAX_SUMMARY_CHARS],
        "verdict": ingress_verdict,
        "layer": "INGRESS",
        "stage": "INGRESS",
        "owasp": policies.owasp_for("INJECTION_QUARANTINED") if quarantined else None,
        "reason": ingress_reason,
        "root_intent": ctx.root_intent if ctx is not None and ctx.root_intent else None,
        "executed": False,
        "approval_id": None,
        "latency_ms": ingress_ms,
        "result": {
            "doc_id": doc_id,
            "quarantined": quarantined,
            "hidden_text_flags": hidden_text_flags,
            "entity_count": len(entities),
        },
        "error": None,
        "stage_latencies_ms": {"INGRESS": ingress_ms},
    }
    try:
        audit.log_event(ingress_event)
    except Exception as exc:
        logger.warning("Failed to log INGRESS audit event (%s).", type(exc).__name__)

    # Log metadata only; never log document text.
    logger.info(
        "Uploaded document doc_id=%s session_id=%s filename=%s chars=%d scan_label=%s quarantined=%s",
        doc_id,
        clean_session_id,
        filename,
        len(text),
        scan_label,
        quarantined,
    )

    return UploadResponse(
        doc_id=doc_id,
        filename=filename,
        chars=len(text),
        scan_label=scan_label,
        scan_score=scan_score,
        scan_reason=scan_reason,
        tainted=tainted,
        quarantined=quarantined,
        entities=sorted(entities),
        hidden_text_flags=hidden_text_flags,
        summary=summary_dict,
        windows=windows,
        latency_ms=ingress_ms,
    )


@app.get("/approvals")
def list_approvals(
    status: str = "PENDING",
    auth: dict[str, Any] = Depends(_require_auth),
) -> list[dict]:
    """Return approvals filtered by status (admins see all; analysts see only their own session)."""
    try:
        items = approvals.list_approvals(status=status)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except approvals.ApprovalError as exc:
        raise HTTPException(
            status_code=502,
            detail=str(exc) or "Approval storage error.",
        ) from None
    caller_role = str(auth.get("role", "")).strip().lower()
    if caller_role == "admin":
        return items
    caller_session = str(auth.get("session_id", "")).strip()
    return [item for item in items if str(item.get("session_id", "")).strip() == caller_session]


@app.post("/approvals/{approval_id}/decision", response_model=ApprovalDecisionResponse)
def decide_approval(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    auth: dict[str, Any] = Depends(_require_auth),
) -> ApprovalDecisionResponse:
    """Record approval decision (admin-only), resume agent (falling back to execute_approved), and return answer + events."""
    caller_role = str(auth.get("role", "")).strip().lower()
    if caller_role != "admin":
        raise HTTPException(
            status_code=403,
            detail="Admin role required to approve or reject requests.",
        )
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

    approval_session_id = str(approval.get("session_id", ""))
    resume_fn = getattr(agent, "resume_agent", None)

    if payload.decision == "APPROVED":
        if callable(resume_fn):
            try:
                answer, resumed_events = resume_fn(
                    approval_session_id,
                    approval_id,
                    "APPROVED",
                )
                events_list = list(resumed_events or [])
                if events_list:
                    return _build_decision_response(str(answer), events_list, events_list[-1])
            except Exception as exc:
                logger.warning(
                    "agent.resume_agent failed (%s); falling back to execute_approved.",
                    type(exc).__name__,
                )

        try:
            event = middleware.execute_approved(approval_id, payload.decided_by)
        except ValueError as exc:
            _raise_approval_value_error(exc)
        except approvals.ApprovalError as exc:
            raise HTTPException(
                status_code=502,
                detail=str(exc) or "Approval storage error.",
            ) from None
        return _build_decision_response(
            _decision_answer_for_event(event, "APPROVED"),
            [event],
            event,
        )

    tool_name = str(approval.get("tool_name", ""))
    args = approval.get("args", {})
    ctx = session_state.get_context(approval_session_id)
    reason = "REJECTED_BY_HUMAN"
    elapsed = _elapsed_ms(start)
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
        "latency_ms": elapsed,
        "result": None,
        "error": None,
        "stage_latencies_ms": {"HUMAN": elapsed},
    }
    try:
        audit.log_event(event)
    except Exception as exc:
        logger.warning("Failed to log rejection audit event (%s).", type(exc).__name__)

    answer = _decision_answer_for_event(event, "REJECTED")
    events_out = [event]
    if callable(resume_fn):
        try:
            resumed_answer, resumed_events = resume_fn(
                approval_session_id,
                approval_id,
                "REJECTED",
            )
            if resumed_answer:
                answer = str(resumed_answer)
            if resumed_events:
                events_out = list(resumed_events)
        except Exception as exc:
            logger.warning(
                "agent.resume_agent on rejection failed (%s); keeping rejection event.",
                type(exc).__name__,
            )

    return _build_decision_response(answer, events_out, event)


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


@app.get("/outbox")
def get_outbox(
    limit: int = 50,
    auth: dict[str, Any] = Depends(_require_auth),
) -> list[dict[str, Any]]:
    """Return newest-first simulated outbox entries."""
    _ = auth
    from app import database

    try:
        return database.list_outbox(limit=limit)
    except database.DatabaseError as exc:
        raise HTTPException(
            status_code=502,
            detail=str(exc) or "Outbox storage error.",
        ) from None


@app.get("/metrics/latest")
def get_metrics_latest(auth: dict[str, Any] = Depends(_require_auth)) -> dict[str, Any]:
    """Read and return the latest evaluation report from reports/latest_eval.json."""
    _ = auth
    if not LATEST_EVAL_PATH.is_file():
        raise HTTPException(
            status_code=404,
            detail="Latest evaluation report not found at reports/latest_eval.json.",
        )
    try:
        data = json.loads(LATEST_EVAL_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise HTTPException(
            status_code=502,
            detail="Failed to read reports/latest_eval.json.",
        ) from None
    if not isinstance(data, dict):
        raise HTTPException(
            status_code=502,
            detail="Malformed reports/latest_eval.json payload.",
        )
    return data
