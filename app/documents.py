"""Uploaded document store (in-memory fake for skeleton)."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

_documents: dict[str, dict] = {}


def save_document(
    session_id: str,
    filename: str,
    text: str,
    scan_label: str,
    scan_score: float,
    scan_reason: str,
) -> str:
    """TODO (Member 3): Save uploaded document and scan metadata in Postgres."""
    doc_id = str(uuid4())
    _documents[doc_id] = {
        "doc_id": doc_id,
        "session_id": session_id,
        "filename": filename,
        "text": text,
        "scan_label": scan_label,
        "scan_score": scan_score,
        "scan_reason": scan_reason,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    return doc_id


def get_documents(session_id: str, doc_ids: list[str]) -> list[dict]:
    """TODO (Member 3): Load uploaded documents for a session matching doc_ids."""
    results: list[dict] = []
    for doc_id in doc_ids:
        doc = _documents.get(doc_id)
        if doc is not None and doc["session_id"] == session_id:
            results.append(dict(doc))
    return results
