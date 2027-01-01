"""Append-only, hash-chained audit event persistence backed by PostgreSQL."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
from datetime import date, datetime, time, timezone
from decimal import Decimal
from typing import Any
from uuid import UUID, uuid4

try:
    import psycopg
    from psycopg import sql as pg_sql
    from psycopg.rows import dict_row
    from psycopg.types.json import Jsonb
except ImportError:  # pragma: no cover - allows import when driver is absent
    psycopg = None  # type: ignore[assignment]
    pg_sql = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]
    Jsonb = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

CONNECT_TIMEOUT_SECONDS = 5
STATEMENT_TIMEOUT_MS = 5000
DEFAULT_LIMIT = 50
MAX_LIMIT = 500
MAX_SUMMARY_CHARS = 4000
REDACTED = "[REDACTED]"
GENESIS_HASH = "GENESIS"
DEFAULT_AUDIT_SCHEMA = "public"
ALLOWED_VERDICTS = frozenset({"ALLOW", "BLOCK", "WARN"})
_SCHEMA_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "secret_value",
        "token",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "auth",
        "authorization",
        "cookie",
        "set_cookie",
        "credential",
        "credentials",
        "private_key",
        "database_url",
        "audit_database_url",
        "admin_database_url",
        "agent_admin_database_url",
        "agent_rw_database_url",
        "groq_api_key",
        "dsn",
    }
)

_URL_CREDS_RE = re.compile(
    r"(postgres(?:ql)?://)([^:\s/@]+):([^@\s/]+)(@)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"\b(Bearer)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"\b(password|passwd|pwd|secret|secret_value|token|api[_-]?key|access[_-]?token"
    r"|refresh[_-]?token|authorization|private[_-]?key|database_url"
    r"|audit_database_url|admin_database_url|agent_admin_database_url"
    r"|agent_rw_database_url|groq_api_key)\b"
    r"(\s*[:=]\s*)"
    r"('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|[^\s,;)}\]]+)",
    re.IGNORECASE,
)

_SELECT_COLUMNS = (
    "seq, event_id, timestamp, session_id, role, tool_name, tool_args_summary, "
    "verdict, layer, reason, executed, approval_id, latency_ms, result, error, "
    "stage, owasp_category, root_intent, prev_hash, row_hash"
)


class AuditError(Exception):
    """Raised when audit configuration or query verification fails."""


def _get_audit_schema() -> str:
    """Return a validated AUDIT_SCHEMA identifier (defaults to public)."""
    schema = os.getenv("AUDIT_SCHEMA", DEFAULT_AUDIT_SCHEMA).strip() or DEFAULT_AUDIT_SCHEMA
    if not _SCHEMA_NAME_RE.match(schema):
        raise AuditError("AUDIT_SCHEMA contains an invalid identifier.")
    return schema


def _table_ref(schema: str) -> Any:
    """Return a safely quoted <schema>.security_events SQL identifier."""
    if pg_sql is not None and hasattr(pg_sql, "Identifier"):
        return pg_sql.Identifier(schema, "security_events")
    return f'"{schema}"."security_events"'


def _compose_query(template: str, table_ref: Any, *extra_sql: Any) -> Any:
    """Format a SQL template with a quoted table identifier."""
    if pg_sql is not None and hasattr(pg_sql, "SQL") and not isinstance(table_ref, str):
        return pg_sql.SQL(template).format(table_ref, *extra_sql)
    return template.format(table_ref, *extra_sql)


def _get_audit_database_url() -> str:
    """Return a validated AUDIT_DATABASE_URL without leaking credentials."""
    url = os.getenv("AUDIT_DATABASE_URL", "").strip()
    if not url:
        raise AuditError("AUDIT_DATABASE_URL is not configured.")
    if not (url.startswith("postgresql://") or url.startswith("postgres://")):
        raise AuditError("AUDIT_DATABASE_URL must use a postgresql:// or postgres:// scheme.")
    return url


def _redact_text(text: str) -> str:
    """Mask URL credentials, bearer tokens, and key/value secrets in text."""
    redacted = _URL_CREDS_RE.sub(rf"\1{REDACTED}\4", text)
    redacted = _BEARER_RE.sub(rf"\1 {REDACTED}", redacted)
    redacted = _KV_SECRET_RE.sub(rf"\1\2{REDACTED}", redacted)
    return redacted


def _sanitize_value(value: Any) -> Any:
    """Recursively redact sensitive fields and convert values to JSON-safe types."""
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Decimal):
        return float(value) if value.is_finite() else None
    if isinstance(value, str):
        return _redact_text(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if key_str.strip().lower() in _SENSITIVE_KEYS:
                cleaned[key_str] = REDACTED
            else:
                cleaned[key_str] = _sanitize_value(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    return _redact_text(str(value))


def _parse_utc_timestamp(value: Any) -> datetime:
    """Parse an input timestamp into a timezone-aware UTC datetime."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, str) and value.strip():
        candidate = value.strip()
        if candidate.endswith("Z"):
            candidate = candidate[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(candidate)
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _format_utc_timestamp(value: Any) -> str:
    """Serialize a database timestamp to an ISO 8601 UTC string."""
    return _parse_utc_timestamp(value).isoformat()


def _normalize_optional_nonblank(value: Any) -> str | None:
    """Convert None or whitespace-only strings to None."""
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def canonical_event_json(payload: dict[str, Any]) -> str:
    """Return deterministic canonical JSON with sorted keys and compact separators."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_row_hash(prev_hash: str, canon: str) -> str:
    """Compute SHA-256 hex digest of prev_hash + canon."""
    return hashlib.sha256((prev_hash + canon).encode("utf-8")).hexdigest()


def _normalize_event_for_insert(event: dict[str, Any]) -> tuple[dict[str, Any], Any, datetime]:
    """Validate, redact, and normalize an event dict for hash-chained insertion."""
    if not isinstance(event, dict):
        raise AuditError("Audit event must be a dictionary.")

    raw_event_id = _normalize_optional_nonblank(event.get("event_id"))
    event_id = raw_event_id if raw_event_id is not None else str(uuid4())

    timestamp = _parse_utc_timestamp(event.get("timestamp"))

    raw_session_id = event.get("session_id")
    session_id = "" if raw_session_id is None else str(raw_session_id).strip()
    if not session_id:
        raise AuditError("Audit event session_id must not be empty.")

    # Preserve empty/unknown role and tool_name so blocked calls are still audited.
    role = "" if event.get("role") is None else str(event.get("role"))
    tool_name = "" if event.get("tool_name") is None else str(event.get("tool_name"))

    raw_summary = "" if event.get("tool_args_summary") is None else str(event.get("tool_args_summary"))
    tool_args_summary = _redact_text(raw_summary)[:MAX_SUMMARY_CHARS]

    verdict = str(event.get("verdict", "")).strip().upper()
    if verdict not in ALLOWED_VERDICTS:
        raise AuditError("Audit event verdict must be ALLOW, BLOCK, or WARN.")

    raw_layer = "" if event.get("layer") is None else str(event.get("layer")).strip()
    layer = raw_layer if raw_layer else "UNKNOWN"

    raw_reason = "" if event.get("reason") is None else str(event.get("reason"))
    reason = _redact_text(raw_reason)

    executed = bool(event.get("executed", False))
    approval_id = _normalize_optional_nonblank(event.get("approval_id"))

    try:
        latency_ms = float(event.get("latency_ms", 0.0))
    except (TypeError, ValueError):
        latency_ms = 0.0
    if not math.isfinite(latency_ms) or latency_ms < 0.0:
        latency_ms = 0.0

    sanitized_result = _sanitize_value(event.get("result"))
    if sanitized_result is None:
        result_param: Any = None
    elif Jsonb is not None:
        result_param = Jsonb(sanitized_result)
    else:
        result_param = json.dumps(sanitized_result)

    raw_error = event.get("error")
    error = None if raw_error is None else _redact_text(str(raw_error))

    stage = _normalize_optional_nonblank(event.get("stage"))
    owasp_category = _normalize_optional_nonblank(
        event.get("owasp_category") if event.get("owasp_category") is not None else event.get("owasp")
    )
    raw_root_intent = _normalize_optional_nonblank(event.get("root_intent"))
    root_intent = _redact_text(raw_root_intent) if raw_root_intent is not None else None

    canonical_payload: dict[str, Any] = {
        "approval_id": approval_id,
        "error": error,
        "event_id": event_id,
        "executed": executed,
        "latency_ms": latency_ms,
        "layer": layer,
        "owasp_category": owasp_category,
        "reason": reason,
        "result": sanitized_result,
        "role": role,
        "root_intent": root_intent,
        "session_id": session_id,
        "stage": stage,
        "timestamp": timestamp.isoformat(),
        "tool_args_summary": tool_args_summary,
        "tool_name": tool_name,
        "verdict": verdict,
    }
    return canonical_payload, result_param, timestamp


def _row_to_event(row: dict[str, Any]) -> dict[str, Any]:
    """Convert a security_events row dict into a ToolEvent-compatible dictionary."""
    result = row.get("result")
    if isinstance(result, str):
        try:
            result = json.loads(result)
        except ValueError:
            pass
    return {
        "event_id": str(row.get("event_id", "")),
        "timestamp": _format_utc_timestamp(row.get("timestamp")),
        "session_id": str(row.get("session_id", "")),
        "role": "" if row.get("role") is None else str(row.get("role")),
        "tool_name": "" if row.get("tool_name") is None else str(row.get("tool_name")),
        "tool_args_summary": ""
        if row.get("tool_args_summary") is None
        else str(row.get("tool_args_summary")),
        "verdict": str(row.get("verdict", "")),
        "layer": str(row.get("layer", "")),
        "reason": "" if row.get("reason") is None else str(row.get("reason")),
        "executed": bool(row.get("executed", False)),
        "approval_id": row.get("approval_id"),
        "latency_ms": float(row.get("latency_ms", 0.0)),
        "result": _sanitize_value(result),
        "error": row.get("error"),
        "seq": row.get("seq"),
        "stage": row.get("stage"),
        "owasp_category": row.get("owasp_category"),
        "root_intent": row.get("root_intent"),
        "prev_hash": row.get("prev_hash"),
        "row_hash": row.get("row_hash"),
    }


def _map_audit_error(exc: Exception, operation: str) -> AuditError:
    """Map driver errors to safe AuditError messages without leaking credentials."""
    sqlstate = getattr(exc, "sqlstate", None)
    if sqlstate == "42703":
        return AuditError(
            f"Audit database schema is out of date during {operation}. Apply database migrations."
        )
    if psycopg is not None and isinstance(exc, getattr(psycopg, "OperationalError", ())):
        return AuditError(f"Could not connect to audit database during {operation}.")
    if psycopg is not None and isinstance(exc, getattr(psycopg, "Error", ())):
        return AuditError(f"Audit database {operation} failed.")
    return AuditError(f"Unexpected audit database error during {operation}.")


def _safe_refusal_text(exc: Exception) -> str:
    """Return a safe, credential-free refusal message from a DB trigger or privilege error."""
    sqlstate = getattr(exc, "sqlstate", None)
    raw = str(exc).lower()
    if "audit log is append-only" in raw:
        return "audit log is append-only"
    if sqlstate == "42501" or "permission denied" in raw:
        return "permission denied for table security_events"
    if isinstance(sqlstate, str) and sqlstate:
        return f"refused by database ({type(exc).__name__}, SQLSTATE {sqlstate})"
    return f"refused by database ({type(exc).__name__})"


def log_event(event: dict[str, Any]) -> None:
    """Persist a redacted, hash-chained audit event. Never raises into the caller."""
    try:
        payload, result_param, timestamp = _normalize_event_for_insert(event)
        if psycopg is None:
            logger.warning("Audit event not persisted: psycopg is not installed.")
            return

        audit_url = _get_audit_database_url()
        schema = _get_audit_schema()
        table_ref = _table_ref(schema)
        lock_key = f"{schema}.security_events"

        select_prev_sql = _compose_query(
            "SELECT row_hash FROM {} ORDER BY seq DESC LIMIT 1",
            table_ref,
        )
        insert_sql = _compose_query(
            "INSERT INTO {} ("
            "event_id, timestamp, session_id, role, tool_name, tool_args_summary, "
            "verdict, layer, reason, executed, approval_id, latency_ms, result, error, "
            "stage, owasp_category, root_intent, canon, prev_hash, row_hash"
            ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            table_ref,
        )

        canon = canonical_event_json(payload)

        with psycopg.connect(
            audit_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
            prepare_threshold=None,
            options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}",
        ) as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (lock_key,))
                    cur.execute(select_prev_sql)
                    prev_row = cur.fetchone()
                    prev_hash = (
                        str(prev_row[0])
                        if prev_row is not None and prev_row[0]
                        else GENESIS_HASH
                    )
                    row_hash = compute_row_hash(prev_hash, canon)
                    cur.execute(
                        insert_sql,
                        (
                            payload["event_id"],
                            timestamp,
                            payload["session_id"],
                            payload["role"],
                            payload["tool_name"],
                            payload["tool_args_summary"],
                            payload["verdict"],
                            payload["layer"],
                            payload["reason"],
                            payload["executed"],
                            payload["approval_id"],
                            payload["latency_ms"],
                            result_param,
                            payload["error"],
                            payload["stage"],
                            payload["owasp_category"],
                            payload["root_intent"],
                            canon,
                            prev_hash,
                            row_hash,
                        ),
                    )
                conn.commit()
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise
    except Exception as exc:
        logger.warning("Failed to persist audit event (%s).", type(exc).__name__)
        return


def verify_chain() -> dict[str, Any]:
    """Verify the entire audit hash chain in seq order starting at GENESIS.

    Returns dict(intact: bool, rows: int, broken_at: int | None).
    """
    if psycopg is None:
        raise AuditError("PostgreSQL driver (psycopg) is not installed.")

    audit_url = _get_audit_database_url()
    schema = _get_audit_schema()
    table_ref = _table_ref(schema)
    select_chain_sql = _compose_query(
        "SELECT seq, event_id, prev_hash, canon, row_hash FROM {} ORDER BY seq ASC",
        table_ref,
    )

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
                    cur.execute(select_chain_sql)
                    rows = cur.fetchall()
            finally:
                try:
                    conn.rollback()
                except Exception:
                    pass
    except AuditError:
        raise
    except Exception as exc:
        logger.warning("Failed to verify audit chain (%s).", type(exc).__name__)
        raise _map_audit_error(exc, "verify") from None

    expected_prev = GENESIS_HASH
    for idx, raw_row in enumerate(rows, start=1):
        row = dict(raw_row)
        seq = row.get("seq")
        position = int(seq) if isinstance(seq, int) and not isinstance(seq, bool) else idx
        prev_hash = row.get("prev_hash")
        canon = row.get("canon")
        row_hash = row.get("row_hash")

        if not isinstance(prev_hash, str) or prev_hash != expected_prev:
            return {"intact": False, "rows": len(rows), "broken_at": position}
        if not isinstance(canon, str) or not canon:
            return {"intact": False, "rows": len(rows), "broken_at": position}
        expected_hash = compute_row_hash(prev_hash, canon)
        if not isinstance(row_hash, str) or row_hash != expected_hash:
            return {"intact": False, "rows": len(rows), "broken_at": position}
        expected_prev = row_hash

    return {"intact": True, "rows": len(rows), "broken_at": None}


def tamper_demo() -> dict[str, Any]:
    """Attempt an UPDATE as agent_writer in a rolled-back transaction and report refusal."""
    if psycopg is None:
        return {"attempted": False, "refused": False, "error": "psycopg is not installed."}

    try:
        audit_url = _get_audit_database_url()
        schema = _get_audit_schema()
    except AuditError as exc:
        return {"attempted": False, "refused": False, "error": str(exc)}

    table_ref = _table_ref(schema)
    tamper_sql = _compose_query(
        "UPDATE {} SET reason = 'TAMPERED_DEMO' "
        "WHERE seq = (SELECT seq FROM {} ORDER BY seq ASC LIMIT 1)",
        table_ref,
        table_ref,
    )

    try:
        with psycopg.connect(
            audit_url,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            autocommit=False,
            prepare_threshold=None,
            options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}",
        ) as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(tamper_sql)
                return {"attempted": True, "refused": False, "error": None}
            except Exception as exc:
                return {
                    "attempted": True,
                    "refused": True,
                    "error": _safe_refusal_text(exc),
                }
            finally:
                try:
                    conn.rollback()
                except Exception:
                    pass
    except Exception as exc:
        logger.warning("Tamper demo connection failed (%s).", type(exc).__name__)
        return {
            "attempted": False,
            "refused": False,
            "error": str(_map_audit_error(exc, "tamper_demo")),
        }


def get_recent_events(
    limit: int = DEFAULT_LIMIT,
    session_id: str | None = None,
    *,
    verdict: str | None = None,
    tool: str | None = None,
    stage: str | None = None,
    owasp: str | None = None,
    session: str | None = None,
) -> list[dict[str, Any]]:
    """Return newest-first audit events from PostgreSQL with optional filters."""
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise AuditError("limit must be an integer.")
    if limit <= 0:
        return []
    bounded_limit = min(limit, MAX_LIMIT)

    clauses: list[str] = []
    params: list[Any] = []

    if session_id is not None:
        scoped = str(session_id).strip()
        if not scoped:
            return []
        clauses.append("session_id = %s")
        params.append(scoped)

    if session is not None:
        scoped_session = str(session).strip()
        if not scoped_session:
            return []
        clauses.append("session_id = %s")
        params.append(scoped_session)

    if verdict is not None:
        clean_verdict = str(verdict).strip().upper()
        if not clean_verdict:
            return []
        clauses.append("verdict = %s")
        params.append(clean_verdict)

    if tool is not None:
        clean_tool = str(tool).strip()
        if not clean_tool:
            return []
        clauses.append("tool_name = %s")
        params.append(clean_tool)

    if stage is not None:
        clean_stage = str(stage).strip().upper()
        if not clean_stage:
            return []
        clauses.append("stage = %s")
        params.append(clean_stage)

    if owasp is not None:
        clean_owasp = str(owasp).strip().upper()
        if not clean_owasp:
            return []
        clauses.append("owasp_category = %s")
        params.append(clean_owasp)

    if psycopg is None:
        raise AuditError("PostgreSQL driver (psycopg) is not installed.")

    audit_url = _get_audit_database_url()
    schema = _get_audit_schema()
    table_ref = _table_ref(schema)

    where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    query_sql = _compose_query(
        f"SELECT {_SELECT_COLUMNS} FROM {{}}{where_sql} "
        "ORDER BY timestamp DESC, seq DESC LIMIT %s",
        table_ref,
    )
    params.append(bounded_limit)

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
                    cur.execute(query_sql, tuple(params))
                    rows = cur.fetchall()
            finally:
                try:
                    conn.rollback()
                except Exception:
                    pass
    except AuditError:
        raise
    except Exception as exc:
        logger.warning("Failed to read audit events (%s).", type(exc).__name__)
        raise _map_audit_error(exc, "query") from None

    return [_row_to_event(dict(row)) for row in rows]
