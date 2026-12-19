"""Human-in-the-loop approval store (in-memory fake for skeleton)."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

_approvals: dict[str, dict] = {
    "demo-approval-001": {
        "approval_id": "demo-approval-001",
        "event_id": "demo-event-001",
        "tool_name": "query_db",
        "args": {"sql": "SELECT id, name, balance FROM customers_safe LIMIT 5"},
        "role": "analyst",
        "session_id": "demo-session-001",
        "user_message": "Show top 5 customers by balance",
        "status": "PENDING",
        "decided_by": None,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "decided_at": None,
    }
}


def create_approval(
    event: dict,
    tool_name: str,
    args: dict,
    role: str,
    session_id: str,
    user_message: str,
) -> str:
    """TODO (Member 3): Insert a PENDING approval row in Postgres via AUDIT_DATABASE_URL."""
    approval_id = str(uuid4())
    _approvals[approval_id] = {
        "approval_id": approval_id,
        "event_id": event.get("event_id"),
        "tool_name": tool_name,
        "args": dict(args),
        "role": role,
        "session_id": session_id,
        "user_message": user_message,
        "status": "PENDING",
        "decided_by": None,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "decided_at": None,
    }
    return approval_id


def list_approvals(status: str = "PENDING") -> list[dict]:
    """TODO (Member 3): Query approvals filtered by status from Postgres."""
    return [dict(a) for a in _approvals.values() if a.get("status") == status]


def get_approval(approval_id: str) -> dict | None:
    """TODO (Member 3): Fetch a single approval record by ID from Postgres."""
    record = _approvals.get(approval_id)
    return dict(record) if record is not None else None


def decide(approval_id: str, decision: str, decided_by: str) -> dict:
    """TODO (Member 3): Transition a PENDING approval to APPROVED or REJECTED atomically."""
    if decision not in {"APPROVED", "REJECTED"}:
        raise ValueError(f"Invalid decision: {decision}")
    record = _approvals.get(approval_id)
    if record is None:
        raise ValueError(f"Approval not found: {approval_id}")
    if record["status"] != "PENDING":
        raise ValueError(f"Approval {approval_id} is not PENDING (status={record['status']})")
    record["status"] = decision
    record["decided_by"] = decided_by
    record["decided_at"] = datetime.now(timezone.utc).isoformat()
    return dict(record)


def mark_executed(approval_id: str) -> bool:
    """TODO (Member 3): Atomically mark an APPROVED record as EXECUTED; return True once."""
    record = _approvals.get(approval_id)
    if record is None or record["status"] != "APPROVED":
        return False
    record["status"] = "EXECUTED"
    return True
