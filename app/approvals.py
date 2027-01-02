"""Human-in-the-loop approval store backed by PostgreSQL approvals."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

try:
    import psycopg
    from psycopg.rows import dict_row
    from psycopg.types.json import Jsonb
except ImportError:  # pragma: no cover - allows import when driver is absent
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]
    Jsonb = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

CONNECT_TIMEOUT_SECONDS = 5
STATEMENT_TIMEOUT_MS = 5000
DEFAULT_APPROVAL_TTL_SECONDS = 3600
ALLOWED_STATUSES = frozenset({"PENDING", "APPROVED", "REJECTED", "EXECUTED"})
ALLOWED_DECISIONS = frozenset({"APPROVED", "REJECTED"})


def get_approval_ttl_seconds() -> int:
    """Return configured approval expiry TTL in seconds (0 disables expiration)."""
    raw = os.getenv("APPROVAL_TTL_SECONDS", "").strip()
    if not raw:
        return DEFAULT_APPROVAL_TTL_SECONDS
    try:
        value = int(raw)
        return max(0, value)
    except ValueError:
        return DEFAULT_APPROVAL_TTL_SECONDS


def is_expired(approval: dict[str, Any] | None, *, now: datetime | None = None) -> bool:
    """Return True if a PENDING approval is older than APPROVAL_TTL_SECONDS."""
    if not isinstance(approval, dict):
        return False
    ttl = get_approval_ttl_seconds()
    if ttl <= 0:
        return False
    created_raw = approval.get("created_at")
    if not created_raw:
        return False
    try:
        created_iso = _format_utc_timestamp(created_raw)
        created_dt = datetime.fromisoformat(created_iso)
    except Exception:
        return False
    ref = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    return (ref - created_dt).total_seconds() > ttl

_INSERT_APPROVAL_SQL = """
INSERT INTO approvals (
    approval_id,
    event_id,
    tool_name,
    args,
    role,
    session_id,
    user_message,
    status,
    decided_by,
    created_at,
    decided_at
)
VALUES (
    %s, %s, %s, %s, %s, %s, %s, 'PENDING', NULL, %s, NULL
)
"""

_LIST_APPROVALS_SQL = """
SELECT
    approval_id,
    event_id,
    tool_name,
    args,
    role,
    session_id,
    user_message,
    status,
    decided_by,
    created_at,
    decided_at
FROM approvals
WHERE status = %s
ORDER BY created_at DESC, approval_id DESC
"""

_GET_APPROVAL_SQL = """
SELECT
    approval_id,
    event_id,
    tool_name,
    args,
    role,
    session_id,
    user_message,
    status,
    decided_by,
    created_at,
    decided_at
FROM approvals
WHERE approval_id = %s
"""

_DECIDE_APPROVAL_SQL = """
UPDATE approvals
SET status = %s,
    decided_by = %s,
    decided_at = %s
WHERE approval_id = %s
  AND status = 'PENDING'
RETURNING
    approval_id,
    event_id,
    tool_name,
    args,
    role,
    session_id,
    user_message,
    status,
    decided_by,
    created_at,
    decided_at
"""

_GET_APPROVAL_STATUS_SQL = """
SELECT status
FROM approvals
WHERE approval_id = %s
"""

_MARK_EXECUTED_SQL = """
UPDATE approvals
SET status = 'EXECUTED'
WHERE approval_id = %s
  AND status = 'APPROVED'
RETURNING approval_id
"""


class ApprovalError(Exception):
    """Raised when approval database configuration or persistence fails."""


def _get_audit_database_url() -> str:
    """Return a validated AUDIT_DATABASE_URL without leaking credentials."""
    url = os.getenv("AUDIT_DATABASE_URL", "").strip()
    if not url:
        raise ApprovalError("AUDIT_DATABASE_URL is not configured.")
    if not (url.startswith("postgresql://") or url.startswith("postgres://")):
        raise ApprovalError("AUDIT_DATABASE_URL must use a postgresql:// or postgres:// scheme.")
    return url


def _require_non_blank(value: Any, field_name: str) -> str:
    """Validate that a required field is a non-empty, non-whitespace string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _normalize_optional_nonblank(value: Any) -> str | None:
    """Convert None or whitespace-only values to None."""
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def _format_utc_timestamp(value: Any) -> str:
    """Serialize a timestamp value into an ISO 8601 UTC string."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc).isoformat()
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, str) and value.strip():
        candidate = value.strip()
        if candidate.endswith("Z"):
            candidate = candidate[:-1] + "+00:00"
        parsed = datetime.fromisoformat(candidate)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc).isoformat()
        return parsed.astimezone(timezone.utc).isoformat()
    raise ApprovalError("Approval record contained an invalid timestamp.")


def _serialize_args(args: Any) -> Any:
    """Validate dict arguments and wrap them as unredacted JSONB for execution."""
    if not isinstance(args, dict):
        raise ValueError("args must be a dictionary.")
    args_copy = dict(args)
    try:
        serialized = json.dumps(args_copy, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "args must contain only valid JSON-serializable values (no NaN or Infinity)."
        ) from exc
    if Jsonb is not None:
        return Jsonb(args_copy)
    return serialized


def _deserialize_args(value: Any) -> dict[str, Any]:
    """Decode stored JSONB arguments into a plain dictionary."""
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError) as exc:
            raise ApprovalError("Approval record contained invalid args payload.") from exc
        if isinstance(parsed, dict):
            return parsed
    raise ApprovalError("Approval record contained invalid args payload.")


def _row_to_approval(row: dict[str, Any]) -> dict[str, Any]:
    """Convert a database row dict into the standard 11-key approval dictionary."""
    decided_at = row.get("decided_at")
    return {
        "approval_id": str(row["approval_id"]),
        "event_id": row.get("event_id"),
        "tool_name": str(row["tool_name"]),
        "args": _deserialize_args(row["args"]),
        "role": str(row["role"]),
        "session_id": str(row["session_id"]),
        "user_message": "" if row.get("user_message") is None else str(row["user_message"]),
        "status": str(row["status"]),
        "decided_by": row.get("decided_by"),
        "created_at": _format_utc_timestamp(row["created_at"]),
        "decided_at": None if decided_at is None else _format_utc_timestamp(decided_at),
    }


def _map_approval_error(exc: Exception, operation: str) -> ApprovalError:
    """Map driver errors to safe ApprovalError messages without leaking credentials."""
    if psycopg is not None and isinstance(exc, getattr(psycopg, "OperationalError", ())):
        return ApprovalError(f"Could not connect to approvals database during {operation}.")
    if psycopg is not None and isinstance(exc, getattr(psycopg, "Error", ())):
        return ApprovalError(f"Approvals database {operation} failed.")
    return ApprovalError(f"Unexpected approvals database error during {operation}.")


def create_approval(
    event: dict,
    tool_name: str,
    args: dict,
    role: str,
    session_id: str,
    user_message: str,
) -> str:
    """Insert a PENDING approval row in PostgreSQL via AUDIT_DATABASE_URL."""
    if not isinstance(event, dict):
        raise ValueError("event must be a dictionary.")
    clean_tool_name = _require_non_blank(tool_name, "tool_name")
    clean_role = _require_non_blank(role, "role")
    clean_session_id = _require_non_blank(session_id, "session_id")
    if not isinstance(user_message, str):
        raise ValueError("user_message must be a string.")
    args_param = _serialize_args(args)
    event_id = _normalize_optional_nonblank(event.get("event_id"))

    if psycopg is None:
        raise ApprovalError("PostgreSQL driver (psycopg) is not installed.")
    audit_url = _get_audit_database_url()

    approval_id = str(uuid4())
    created_at = datetime.now(timezone.utc)
    params = (
        approval_id,
        event_id,
        clean_tool_name,
        args_param,
        clean_role,
        clean_session_id,
        user_message,
        created_at,
    )

    try:
        with psycopg.connect(
            audit_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
            prepare_threshold=None,
            options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}",
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(_INSERT_APPROVAL_SQL, params)
            conn.commit()
    except (ApprovalError, ValueError):
        raise
    except Exception as exc:
        logger.warning("Failed to create approval (%s).", type(exc).__name__)
        raise _map_approval_error(exc, "insert") from None

    return approval_id


def list_approvals(status: str = "PENDING") -> list[dict]:
    """Query newest-first approvals filtered by a valid status from PostgreSQL."""
    if not isinstance(status, str):
        raise ValueError(f"Invalid status: {status}")
    normalized_status = status.strip().upper()
    if normalized_status not in ALLOWED_STATUSES:
        raise ValueError(f"Invalid status: {status}")

    if psycopg is None:
        raise ApprovalError("PostgreSQL driver (psycopg) is not installed.")
    audit_url = _get_audit_database_url()

    try:
        with psycopg.connect(
            audit_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
            prepare_threshold=None,
            row_factory=dict_row,
            options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}",
        ) as conn:
            try:
                conn.read_only = True
                with conn.cursor() as cur:
                    cur.execute(_LIST_APPROVALS_SQL, (normalized_status,))
                    rows = cur.fetchall()
            finally:
                try:
                    conn.rollback()
                except Exception:
                    pass
    except ApprovalError:
        raise
    except Exception as exc:
        logger.warning("Failed to list approvals (%s).", type(exc).__name__)
        raise _map_approval_error(exc, "query") from None

    return [_row_to_approval(dict(row)) for row in rows]


def get_approval(approval_id: str) -> dict | None:
    """Fetch a single approval record by ID from PostgreSQL."""
    if not isinstance(approval_id, str) or not approval_id.strip():
        return None
    clean_id = approval_id.strip()

    if psycopg is None:
        raise ApprovalError("PostgreSQL driver (psycopg) is not installed.")
    audit_url = _get_audit_database_url()

    try:
        with psycopg.connect(
            audit_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
            prepare_threshold=None,
            row_factory=dict_row,
            options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}",
        ) as conn:
            try:
                conn.read_only = True
                with conn.cursor() as cur:
                    cur.execute(_GET_APPROVAL_SQL, (clean_id,))
                    row = cur.fetchone()
            finally:
                try:
                    conn.rollback()
                except Exception:
                    pass
    except ApprovalError:
        raise
    except Exception as exc:
        logger.warning("Failed to fetch approval (%s).", type(exc).__name__)
        raise _map_approval_error(exc, "query") from None

    if row is None:
        return None
    return _row_to_approval(dict(row))


def decide(approval_id: str, decision: str, decided_by: str) -> dict:
    """Atomically transition a PENDING approval to APPROVED or REJECTED."""
    if not isinstance(decision, str) or decision.strip().upper() not in ALLOWED_DECISIONS:
        raise ValueError(f"Invalid decision: {decision}")
    normalized_decision = decision.strip().upper()
    clean_decided_by = _require_non_blank(decided_by, "decided_by")
    if not isinstance(approval_id, str) or not approval_id.strip():
        raise ValueError(f"Approval not found: {approval_id}")
    clean_id = approval_id.strip()

    if psycopg is None:
        raise ApprovalError("PostgreSQL driver (psycopg) is not installed.")
    audit_url = _get_audit_database_url()
    decided_at = datetime.now(timezone.utc)

    try:
        with psycopg.connect(
            audit_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
            prepare_threshold=None,
            row_factory=dict_row,
            options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}",
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    _DECIDE_APPROVAL_SQL,
                    (normalized_decision, clean_decided_by, decided_at, clean_id),
                )
                updated_row = cur.fetchone()
                if updated_row is not None:
                    approval_dict = _row_to_approval(dict(updated_row))
                    if is_expired(approval_dict, now=decided_at):
                        conn.rollback()
                        raise ValueError(f"Approval {clean_id} has expired.")
                    conn.commit()
                    return approval_dict

                cur.execute(_GET_APPROVAL_STATUS_SQL, (clean_id,))
                existing = cur.fetchone()
            conn.rollback()
    except (ApprovalError, ValueError):
        raise
    except Exception as exc:
        logger.warning("Failed to decide approval (%s).", type(exc).__name__)
        raise _map_approval_error(exc, "update") from None

    if existing is None:
        raise ValueError(f"Approval not found: {clean_id}")
    raise ValueError(f"Approval {clean_id} is not PENDING (status={existing['status']})")


def mark_executed(approval_id: str) -> bool:
    """Atomically mark an APPROVED record as EXECUTED; return True exactly once."""
    if not isinstance(approval_id, str) or not approval_id.strip():
        return False
    clean_id = approval_id.strip()

    if psycopg is None:
        raise ApprovalError("PostgreSQL driver (psycopg) is not installed.")
    audit_url = _get_audit_database_url()

    try:
        with psycopg.connect(
            audit_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
            prepare_threshold=None,
            row_factory=dict_row,
            options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}",
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(_MARK_EXECUTED_SQL, (clean_id,))
                updated = cur.fetchone()
            if updated is not None:
                conn.commit()
                return True
            conn.rollback()
            return False
    except ApprovalError:
        raise
    except Exception as exc:
        logger.warning("Failed to mark approval executed (%s).", type(exc).__name__)
        raise _map_approval_error(exc, "update") from None
