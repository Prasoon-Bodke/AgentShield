"""Pydantic v2 request and response schemas for the FastAPI gateway."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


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
    stage_latencies_ms: dict[str, float] = Field(default_factory=dict)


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
    quarantined: bool = False
    entities: list[str] = Field(default_factory=list)
    hidden_text_flags: list[str] = Field(default_factory=list)
    summary: dict[str, Any] | None = None
    windows: int = 0
    latency_ms: float = 0.0


class ApprovalDecisionRequest(BaseModel):
    """Request body for POST /approvals/{approval_id}/decision."""

    decision: Literal["APPROVED", "REJECTED"]
    decided_by: str = Field(..., min_length=1)

    @field_validator("decided_by")
    @classmethod
    def _validate_decided_by(cls, value: str) -> str:
        """Reject empty or whitespace-only decided_by."""
        return _require_non_blank(value)


class ApprovalDecisionResponse(ToolEvent):
    """Response body for POST /approvals/{approval_id}/decision with answer, events, and decisive event fields."""

    answer: str = ""
    tool_events: list[ToolEvent] = Field(default_factory=list)


class AuditVerifyResponse(BaseModel):
    """Response body for GET /audit/verify."""

    intact: bool
    rows: int
    broken_at: int | None = None


class TamperDemoResponse(BaseModel):
    """Response body for POST /audit/tamper-demo."""

    attempted: bool
    refused: bool
    error: str | None = None


class SendEmailArgs(BaseModel):
    """Strict argument schema for the simulated send_email tool."""

    model_config = ConfigDict(extra="forbid")

    to: str = Field(..., min_length=1)
    subject: str = Field(..., min_length=1, max_length=200)
    body: str = Field(..., max_length=5000)

    @field_validator("to", "subject")
    @classmethod
    def _validate_non_blank(cls, value: str) -> str:
        """Reject empty or whitespace-only recipient or subject."""
        return _require_non_blank(value)


class ExportCsvArgs(BaseModel):
    """Strict argument schema for the export_csv tool."""

    model_config = ConfigDict(extra="forbid")

    sql: str = Field(..., min_length=1)
    filename: str = Field(..., pattern=r"^[A-Za-z0-9_-]{1,64}\.csv$")

    @field_validator("sql")
    @classmethod
    def _validate_sql_non_blank(cls, value: str) -> str:
        """Reject empty or whitespace-only SQL."""
        return _require_non_blank(value)


class UpdateRecordArgs(BaseModel):
    """Strict argument schema for the update_record tool."""

    model_config = ConfigDict(extra="forbid")

    table: Literal["support_tickets"]
    record_id: int = Field(..., gt=0)
    field: Literal["status", "note"]
    value: str = Field(..., min_length=1, max_length=500)

    @field_validator("record_id", mode="before")
    @classmethod
    def _reject_bool_id(cls, value: Any) -> Any:
        """Reject boolean values where an integer record_id is required."""
        if isinstance(value, bool):
            raise ValueError("record_id must be an integer, not a boolean")
        return value

    @field_validator("value")
    @classmethod
    def _validate_value_non_blank(cls, value: str) -> str:
        """Reject empty or whitespace-only update values."""
        return _require_non_blank(value)
