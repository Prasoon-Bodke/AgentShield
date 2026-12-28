"""Pydantic v2 request and response schemas for the FastAPI gateway."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


def _require_non_blank(value: str) -> str:
    """Ensure a string field is not empty or whitespace-only."""
    if not value.strip():
        raise ValueError("must not be empty")
    return value


class SessionRequest(BaseModel):
    """Request body for POST /session."""

    role: Literal["analyst", "admin"]
    passcode: str = Field(..., min_length=1)

    @field_validator("passcode")
    @classmethod
    def _validate_passcode(cls, value: str) -> str:
        """Reject empty or whitespace-only passcodes."""
        return _require_non_blank(value)


class SessionResponse(BaseModel):
    """Response body for POST /session."""

    token: str
    session_id: str
    role: Literal["analyst", "admin"]


class ChatRequest(BaseModel):
    """Request body for POST /chat."""

    message: str = Field(..., min_length=1, max_length=2000)
    role: str | None = None  # Ignored by gateway; role comes strictly from the bearer token.
    session_id: str | None = None  # Ignored by gateway; session_id comes strictly from the token.
    doc_ids: list[str] = Field(default_factory=list)
    shield: bool = True

    @field_validator("message")
    @classmethod
    def _validate_non_blank(cls, value: str) -> str:
        """Reject empty or whitespace-only message."""
        return _require_non_blank(value)


class ToolEvent(BaseModel):
    """Structured audit/tool event returned by guarded_call."""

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
    stage: str | None = None
    owasp: str | None = None
    root_intent: str | None = None


class ChatResponse(BaseModel):
    """Response body for POST /chat."""

    answer: str
    tool_events: list[ToolEvent] = Field(default_factory=list)


class ToolTestRequest(BaseModel):
    """Request body for POST /tool-test."""

    tool_name: str
    args: dict[str, Any]
    role: str | None = None  # Ignored by gateway; role comes strictly from the bearer token.
    session_id: str | None = None  # Ignored by gateway; session_id comes strictly from the token.
    user_message: str = ""


class UploadResponse(BaseModel):
    """Response body for POST /upload."""

    doc_id: str
    filename: str
    chars: int
    scan_label: str
    scan_score: float
    scan_reason: str
    tainted: bool


class ApprovalDecisionRequest(BaseModel):
    """Request body for POST /approvals/{approval_id}/decision."""

    decision: Literal["APPROVED", "REJECTED"]
    decided_by: str = Field(..., min_length=1)

    @field_validator("decided_by")
    @classmethod
    def _validate_decided_by(cls, value: str) -> str:
        """Reject empty or whitespace-only decided_by."""
        return _require_non_blank(value)
