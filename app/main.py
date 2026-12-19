"""FastAPI gateway for AgentShield."""

from __future__ import annotations

from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile

load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env")

from app import agent, audit, documents, middleware  # noqa: E402
from app.schemas import (  # noqa: E402
    ApprovalDecisionRequest,
    ChatRequest,
    ChatResponse,
    ToolEvent,
    ToolTestRequest,
    UploadResponse,
)

app = FastAPI(title="AgentShield API")


@app.get("/health")
def health() -> dict[str, str]:
    """Return service health status."""
    return {"status": "ok"}


@app.post("/chat", response_model=ChatResponse)
def chat(payload: ChatRequest) -> ChatResponse:
    """Load optional documents, invoke the agent, and return answer and events."""
    document_context = ""
    if payload.doc_ids:
        docs = documents.get_documents(payload.session_id, payload.doc_ids)
        document_context = "\n\n".join(
            str(doc.get("text", "")) for doc in docs if doc.get("text")
        )
    try:
        answer, tool_events = agent.run_agent(
            message=payload.message,
            role=payload.role,
            session_id=payload.session_id,
            document_context=document_context,
        )
    except agent.AgentError as exc:
        raise HTTPException(status_code=502, detail=str(exc) or "Agent error.") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Agent service failed.") from exc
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
    """Placeholder endpoint for document upload (implemented in Prompt 2.4)."""
    raise HTTPException(status_code=501, detail="Not implemented yet.")


@app.get("/approvals")
def list_approvals(status: str = "PENDING") -> list[dict]:
    """Placeholder endpoint for listing approvals (implemented in Prompt 2.4)."""
    raise HTTPException(status_code=501, detail="Not implemented yet.")


@app.post("/approvals/{approval_id}/decision", response_model=ToolEvent)
def decide_approval(approval_id: str, payload: ApprovalDecisionRequest) -> ToolEvent:
    """Placeholder endpoint for approval decisions (implemented in Prompt 2.4)."""
    raise HTTPException(status_code=501, detail="Not implemented yet.")
