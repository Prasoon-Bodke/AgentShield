"""Uploaded document store backed by PostgreSQL documents."""

from __future__ import annotations

import logging
import math
import os
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover - allows import when driver is absent
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

CONNECT_TIMEOUT_SECONDS = 5
ALLOWED_SCAN_LABELS = frozenset({"CLEAN", "SUSPICIOUS", "INJECTION"})

_INSERT_DOCUMENT_SQL = """
INSERT INTO documents (
    doc_id,
    session_id,
    filename,
    text,
    scan_label,
    scan_score,
    scan_reason,
    created_at
)
VALUES (
    %s, %s, %s, %s, %s, %s, %s, %s
)
"""

_GET_DOCUMENTS_SQL = """
SELECT
    doc_id,
    session_id,
    filename,
    text,
    scan_label,
    scan_score,
    scan_reason,
    created_at
FROM documents
WHERE session_id = %s
  AND doc_id = ANY(%s)
ORDER BY created_at DESC, doc_id DESC
"""


class DocumentError(Exception):
    """Raised when document database configuration or persistence fails."""


def _get_audit_database_url() -> str:
    """Return a validated AUDIT_DATABASE_URL without leaking credentials."""
    url = os.getenv("AUDIT_DATABASE_URL", "").strip()
    if not url:
        raise DocumentError("AUDIT_DATABASE_URL is not configured.")
    if not (url.startswith("postgresql://") or url.startswith("postgres://")):
        raise DocumentError("AUDIT_DATABASE_URL must use a postgresql:// or postgres:// scheme.")
    return url


def _require_non_blank(value: Any, field_name: str) -> str:
    """Validate that a required field is a non-empty, non-whitespace string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _validate_scan_label(scan_label: Any) -> str:
    """Validate scan_label against the schema allowlist."""
    if not isinstance(scan_label, str):
        raise ValueError(f"Invalid scan_label: {scan_label}")
    normalized = scan_label.strip().upper()
    if normalized not in ALLOWED_SCAN_LABELS:
        raise ValueError(f"Invalid scan_label: {scan_label}")
    return normalized


def _validate_scan_score(scan_score: Any) -> float:
    """Validate scan_score is a finite number between 0.0 and 1.0 inclusive."""
    if isinstance(scan_score, bool) or not isinstance(scan_score, (int, float)):
        raise ValueError("scan_score must be a finite float between 0.0 and 1.0.")
    score = float(scan_score)
    if not math.isfinite(score) or score < 0.0 or score > 1.0:
        raise ValueError("scan_score must be a finite float between 0.0 and 1.0.")
    return score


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
    raise DocumentError("Document record contained an invalid timestamp.")


def _row_to_document(row: dict[str, Any]) -> dict[str, Any]:
    """Convert a database row dict into the standard 8-key document dictionary."""
    return {
        "doc_id": str(row["doc_id"]),
        "session_id": str(row["session_id"]),
        "filename": str(row["filename"]),
        "text": str(row["text"]),
        "scan_label": str(row["scan_label"]),
        "scan_score": float(row["scan_score"]),
        "scan_reason": str(row["scan_reason"]),
        "created_at": _format_utc_timestamp(row["created_at"]),
    }


def _map_document_error(exc: Exception, operation: str) -> DocumentError:
    """Map driver errors to safe DocumentError messages without leaking credentials."""
    if psycopg is not None and isinstance(exc, getattr(psycopg, "OperationalError", ())):
        return DocumentError(f"Could not connect to documents database during {operation}.")
    if psycopg is not None and isinstance(exc, getattr(psycopg, "Error", ())):
        return DocumentError(f"Documents database {operation} failed.")
    return DocumentError(f"Unexpected documents database error during {operation}.")


def save_document(
    session_id: str,
    filename: str,
    text: str,
    scan_label: str,
    scan_score: float,
    scan_reason: str,
) -> str:
    """Save an uploaded document and scan metadata in PostgreSQL via AUDIT_DATABASE_URL."""
    clean_session_id = _require_non_blank(session_id, "session_id")
    clean_filename = _require_non_blank(filename, "filename")
    if not isinstance(text, str):
        raise ValueError("text must be a string.")
    clean_label = _validate_scan_label(scan_label)
    clean_score = _validate_scan_score(scan_score)
    if not isinstance(scan_reason, str):
        raise ValueError("scan_reason must be a string.")

    if psycopg is None:
        raise DocumentError("PostgreSQL driver (psycopg) is not installed.")
    audit_url = _get_audit_database_url()

    doc_id = str(uuid4())
    created_at = datetime.now(timezone.utc)
    params = (
        doc_id,
        clean_session_id,
        clean_filename,
        text,
        clean_label,
        clean_score,
        scan_reason,
        created_at,
    )

    try:
        with psycopg.connect(
            audit_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
            prepare_threshold=None,
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(_INSERT_DOCUMENT_SQL, params)
            conn.commit()
    except (DocumentError, ValueError):
        raise
    except Exception as exc:
        logger.warning("Failed to save document (%s).", type(exc).__name__)
        raise _map_document_error(exc, "insert") from None

    return doc_id


def get_documents(session_id: str, doc_ids: list[str]) -> list[dict]:
    """Load uploaded documents strictly scoped to session_id and matching doc_ids."""
    if not isinstance(session_id, str) or not session_id.strip():
        return []
    if not isinstance(doc_ids, (list, tuple, set)) or not doc_ids:
        return []
    cleaned_ids = [
        doc_id.strip()
        for doc_id in doc_ids
        if isinstance(doc_id, str) and doc_id.strip()
    ]
    if not cleaned_ids:
        return []
    scoped_session = session_id.strip()

    if psycopg is None:
        raise DocumentError("PostgreSQL driver (psycopg) is not installed.")
    audit_url = _get_audit_database_url()

    try:
        with psycopg.connect(
            audit_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
            prepare_threshold=None,
            row_factory=dict_row,
        ) as conn:
            try:
                conn.read_only = True
                with conn.cursor() as cur:
                    cur.execute(_GET_DOCUMENTS_SQL, (scoped_session, cleaned_ids))
                    rows = cur.fetchall()
            finally:
                try:
                    conn.rollback()
                except Exception:
                    pass
    except DocumentError:
        raise
    except Exception as exc:
        logger.warning("Failed to load documents (%s).", type(exc).__name__)
        raise _map_document_error(exc, "query") from None

    return [_row_to_document(dict(row)) for row in rows]
