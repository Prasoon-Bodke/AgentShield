"""Pydantic v2 request and response schemas for the FastAPI gateway."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ChatRequest(BaseModel):
    """TODO (Member 2): Request body for POST /chat."""

    message: str
    role: Literal["analyst", "admin"]
    session_id: str
    doc_ids: list[str] = Field(default_factory=list)


class ToolEvent(BaseModel):
    """TODO (Member 2): Structured audit/tool event returned by guarded_call."""

    event_id: str
    timestamp: str
    session_id: str
    role: str
    tool_name: str
    tool_args_summary: str
    verdict: Literal["ALLOW", "BLOCK", "WARN"]
    layer: str
    reason: str
    executed: bool
    approval_id: str | None = None
    latency_ms: float
    result: Any = None
    error: str | None = None


class ChatResponse(BaseModel):
    """TODO (Member 2): Response body for POST /chat."""

    answer: str
    tool_events: list[ToolEvent] = Field(default_factory=list)


class ToolTestRequest(BaseModel):
    """TODO (Member 2): Request body for POST /tool-test."""

    tool_name: str
    args: dict[str, Any]
    role: Literal["analyst", "admin"]
    session_id: str
    user_message: str = ""


class UploadResponse(BaseModel):
    """TODO (Member 2): Response body for POST /upload."""

    doc_id: str
    filename: str
    chars: int
    scan_label: str
    scan_score: float
    scan_reason: str
    tainted: bool


class ApprovalDecisionRequest(BaseModel):
    """TODO (Member 2): Request body for POST /approvals/{approval_id}/decision."""

    decision: Literal["APPROVED", "REJECTED"]
    decided_by: str
