"""FastAPI gateway for AgentShield."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile

load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env")

from app import (  # noqa: E402
    agent,
    approvals,
    audit,
    documents,
    ingest,
    injection,
    middleware,
    session_state,
)
from app.schemas import (  # noqa: E402
    ApprovalDecisionRequest,
    ChatRequest,
    ChatResponse,
    ToolEvent,
    ToolTestRequest,
    UploadResponse,
)

logger = logging.getLogger(__name__)

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_DOCUMENT_CONTEXT_CHARS = 12_000
ALLOWED_UPLOAD_EXTENSIONS = frozenset({".pdf", ".txt", ".md"})
_MAX_SUMMARY_CHARS = 200

app = FastAPI(title="AgentShield API")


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
def health() -> dict[str, str]:
    """Return service health status."""
    return {"status": "ok"}


@app.post("/chat", response_model=ChatResponse)
def chat(payload: ChatRequest) -> ChatResponse:
    """Load optional documents, invoke the agent, and return answer and events."""
    document_context = ""
    if payload.doc_ids:
        try:
            docs = documents.get_documents(payload.session_id, payload.doc_ids)
        except documents.DocumentError as exc:
            raise HTTPException(
                status_code=502,
                detail=str(exc) or "Document storage error.",
            ) from None
        document_context = _build_document_context(docs)
    try:
        answer, tool_events = agent.run_agent(
            message=payload.message,
            role=payload.role,
            session_id=payload.session_id,
            document_context=document_context,
        )
    except agent.AgentError as exc:
        raise HTTPException(status_code=502, detail=str(exc) or "Agent error.") from None
    except Exception:
        raise HTTPException(status_code=502, detail="Agent service failed.") from None
    return ChatResponse(answer=answer, tool_events=tool_events)


@app.get("/events", response_model=list[ToolEvent])
def get_events(limit: int = 50) -> list[ToolEvent]:
    """Return newest-first audit events."""
    return audit.get_recent_events(limit=limit)


@app.post("/tool-test", response_model=ToolEvent)
def tool_test(payload: ToolTestRequest) -> ToolEvent:
    """Run a direct tool call through guarded_call for testing and demos."""
    return middleware.guarded_call(
        tool_name=payload.tool_name,
        args=payload.args,
        role=payload.role,
        session_id=payload.session_id,
        user_message=payload.user_message,
    )


@app.post("/upload", response_model=UploadResponse)
def upload(
    file: UploadFile = File(...),
    session_id: str = Form(...),
) -> UploadResponse:
    """Validate, extract, scan, and store an uploaded PDF, TXT, or MD document."""
    clean_session_id = session_id.strip()
    if not clean_session_id:
        raise HTTPException(status_code=422, detail="session_id must not be empty.")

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
def list_approvals(status: str = "PENDING") -> list[dict]:
    """Return approvals filtered by status."""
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
def decide_approval(approval_id: str, payload: ApprovalDecisionRequest) -> ToolEvent:
    """Record a human approval decision and execute or log rejection."""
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
    event = {
        "event_id": str(uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "session_id": str(approval.get("session_id", "")),
        "role": str(approval.get("role", "")),
        "tool_name": tool_name,
        "tool_args_summary": _summarize_args(tool_name, args),
        "verdict": "BLOCK",
        "layer": "HUMAN",
        "reason": "REJECTED_BY_HUMAN",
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
