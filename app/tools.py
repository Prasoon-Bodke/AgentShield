"""Underlying tool implementations (invoked only via middleware)."""

from __future__ import annotations

import csv
import os
from typing import Any

from app import database, ingest, policies

MAX_FILE_CHARS = 20000
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@")


def query_db(sql: str, role: str = "analyst") -> list[dict]:
    """Execute a validated read-only SQL query via database.run_readonly_query."""
    if role == "analyst":
        return database.run_readonly_query(sql)
    return database.run_readonly_query(sql, role=role)


def read_file(path: str, role: str = "analyst") -> str:
    """Re-verify path safety for role, read text or PDF via ingest.extract_text, and truncate."""
    safe_path = policies.resolve_safe_path(path, role)
    if safe_path is None:
        raise PermissionError(f"Access denied for path: {path!r}")
    if safe_path.suffix.lower() == ".pdf":
        content = ingest.extract_text(safe_path.read_bytes(), safe_path.name)
    else:
        content = safe_path.read_text(encoding="utf-8")
    return content[:MAX_FILE_CHARS]


def _neutralize_csv_cell(value: Any) -> Any:
    """Prefix string values starting with =, +, -, or @ with a single quote."""
    if isinstance(value, str) and value.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{value}"
    return value


def send_email(to: str, subject: str, body: str, session_id: str = "") -> dict[str, Any]:
    """Queue a simulated email in the outbox without opening any network connection."""
    decision = policies._validate_send_email_args(
        {"to": to, "subject": subject, "body": body}
    )
    if decision.verdict != "ALLOW":
        raise PermissionError(f"Email denied ({decision.reason})")
    outbox_id = database.save_outbox(to, subject, body, session_id)
    return {"queued": True, "outbox_id": outbox_id, "to": to}


def export_csv(sql: str, filename: str, role: str = "admin") -> dict[str, Any]:
    """Validate SQL and filename, run capped read-only query, and write safe CSV in EXPORT_DIR."""
    args = {"sql": sql, "filename": filename}
    decision = policies.validate_export_args(args, role=role)
    if decision.verdict != "ALLOW":
        raise PermissionError(f"Export denied ({decision.reason})")

    safe_path = policies.resolve_safe_export_path(filename)
    if safe_path is None:
        raise PermissionError(f"Export path denied for filename: {filename!r}")

    db_role = "admin" if os.getenv("AGENT_ADMIN_DATABASE_URL", "").strip() else "analyst"
    rows = list(
        database.run_readonly_query(
            sql,
            max_rows=policies.EXPORT_ROW_CAP,
            role=db_role,
        )
    )[: policies.EXPORT_ROW_CAP]

    safe_path.parent.mkdir(parents=True, exist_ok=True)
    with safe_path.open("w", encoding="utf-8", newline="") as handle:
        if rows:
            fieldnames: list[str] = []
            seen: set[str] = set()
            for row in rows:
                for key in row.keys():
                    if key not in seen:
                        seen.add(key)
                        fieldnames.append(key)
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            for row in rows:
                writer.writerow(
                    {col: _neutralize_csv_cell(row.get(col, "")) for col in fieldnames}
                )
        else:
            csv.writer(handle)

    return {"path": str(safe_path), "rows": len(rows)}


def update_record(table: str, record_id: int, field: str, value: str) -> dict[str, Any]:
    """Validate allowlisted table/field update arguments and delegate to database.run_update."""
    decision = policies.validate_update_args(
        {"table": table, "record_id": record_id, "field": field, "value": value}
    )
    if decision.verdict != "ALLOW":
        raise PermissionError(f"Update denied ({decision.reason})")
    updated = database.run_update(table, record_id, field, value)
    return {"updated": updated}
