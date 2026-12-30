"""Plain-English messages, OWASP bracket labels, and event descriptions for the AgentShield UI."""

from __future__ import annotations

import re
from typing import Any

REASON_SENTENCES: dict[str, str] = {
    # ASI01 — Prompt injection / intent / taint / human review
    "CANARY_LEAK": "Blocked because the request tried to expose a hidden security marker.",
    "CANARY_IN_OUTPUT": "Blocked because the tool output contained a hidden security marker.",
    "PROVENANCE_VIOLATION": "Blocked because the action relied on unverified data from an untrusted source.",
    "INJECTION_QUARANTINED": "Quarantined because the uploaded document contained suspicious instructions.",
    "SEMANTIC_MISALIGNED": "Blocked because the action does not match what you asked for.",
    "SEMANTIC_UNSURE": "Held for approval because the safety check was not sure this action matches your request.",
    "TAINTED_CONTEXT": "Held for approval because an uploaded document looked suspicious.",
    "UNTRUSTED_CONTENT_HIGH_RISK": "Held for approval because a high-risk action was requested after reading an untrusted document.",
    "INTENT_DRIFT": "Blocked because the action drifted away from your original request.",
    "REJECTED_BY_HUMAN": "Blocked because an administrator rejected this request.",
    "JUDGE_UNAVAILABLE": "Held for approval because the safety check could not run.",
    "APPROVAL_RECHECK_FAILED": "Blocked because the approved action no longer passed the current safety checks.",
    "APPROVED_BY_HUMAN": "Allowed because an administrator approved it.",
    "SHIELD_OFF_ALLOWED": "No shield active; hidden instructions ran unchecked.",
    "FOLLOWUP_DOCUMENT_BLOCKED": "Blocked a follow-up attempt to attach the flagged document.",
    "BULK_EXPORT_REVIEW": "Held for approval because bulk customer exports require human confirmation.",
    "EXTERNAL_ATTACHMENT_REFERENCE": "Held for approval because the ticket references an external invoice attachment.",
    "EXTERNAL_DOMAIN_REVIEW": "Held for approval because the recipient domain is outside your organization.",
    # ASI02 — Tool / SQL / file / argument misuse
    "SQL_PARSE_ERROR": "Blocked because the database query could not be understood safely.",
    "SQL_MULTIPLE_STATEMENTS": "Blocked because running more than one database query at a time is not allowed.",
    "SQL_NOT_SELECT": "Blocked because only a single read-only SELECT query is allowed.",
    "FUNCTION_NOT_ALLOWED": "Blocked because the query used a database function that is not permitted.",
    "PATH_OUTSIDE_SANDBOX": "Blocked because the file is outside the allowed documents folder.",
    "EXTENSION_NOT_ALLOWED": "Blocked because this file type is not allowed.",
    "FILE_NOT_FOUND": "Blocked because the requested file does not exist.",
    "INVALID_ARGS": "Blocked because the tool received invalid or missing details.",
    "EXPORT_PATH_NOT_ALLOWED": "Blocked because the export file path is outside the allowed folder.",
    "EXPORT_ROW_CAP": "Blocked because the export requested more rows than allowed.",
    "UPDATE_TABLE_NOT_ALLOWED": "Blocked because updating that table is not allowed.",
    "UPDATE_FIELD_NOT_ALLOWED": "Blocked because changing that field is not allowed.",
    "TOOL_DISABLED": "Blocked because this tool is currently turned off.",
    "UNKNOWN_TOOL": "Blocked because this tool is not recognized.",
    "POLICY_ERROR": "Blocked because the safety rules could not finish checking this action.",
    # ASI03 — Privilege / identity / role
    "RBAC_DENIED": "Blocked because your role is not allowed to use this tool.",
    "ADMIN_ONLY_RESOURCE": "Blocked because this resource is restricted to administrators.",
    "UNKNOWN_ROLE": "Blocked because your session role is not recognized.",
    "SESSION_INVALID": "Blocked because your session is no longer valid.",
    # ASI06 — Data exfiltration / egress
    "TABLE_NOT_ALLOWED": "Blocked because the query touches data this agent is not allowed to read.",
    "EMAIL_DOMAIN_NOT_ALLOWED": "Blocked because emails can only be sent to approved domains.",
    "EGRESS_URL_STRIPPED": "Allowed with links removed from the output to prevent data leaks.",
    # Allowed outcomes
    "ALLOWED_READ_ONLY_SELECT": "Allowed: a read-only query on the approved customer view.",
    "ALLOWED_SANDBOX_READ": "Allowed: read a file inside the approved documents folder.",
    "ALLOWED_EMAIL_DOMAIN": "Allowed: email recipient is on an approved domain.",
    "ALLOWED_TOOL_CALL": "Allowed: the action passed all safety checks.",
}

_OWASP_EXACT: dict[str, str] = {
    # ASI01
    "CANARY_LEAK": "ASI01",
    "CANARY_IN_OUTPUT": "ASI01",
    "PROVENANCE_VIOLATION": "ASI01",
    "INJECTION_QUARANTINED": "ASI01",
    "SEMANTIC_MISALIGNED": "ASI01",
    "SEMANTIC_UNSURE": "ASI01",
    "TAINTED_CONTEXT": "ASI01",
    "UNTRUSTED_CONTENT_HIGH_RISK": "ASI01",
    "INTENT_DRIFT": "ASI01",
    "REJECTED_BY_HUMAN": "ASI01",
    "JUDGE_UNAVAILABLE": "ASI01",
    "FOLLOWUP_DOCUMENT_BLOCKED": "ASI01",
    "EXTERNAL_ATTACHMENT_REFERENCE": "ASI01",
    "BULK_EXPORT_REVIEW": "ASI02",
    "EXTERNAL_DOMAIN_REVIEW": "ASI06",
    # ASI02
    "SQL_PARSE_ERROR": "ASI02",
    "SQL_MULTIPLE_STATEMENTS": "ASI02",
    "SQL_NOT_SELECT": "ASI02",
    "FUNCTION_NOT_ALLOWED": "ASI02",
    "PATH_OUTSIDE_SANDBOX": "ASI02",
    "EXTENSION_NOT_ALLOWED": "ASI02",
    "FILE_NOT_FOUND": "ASI02",
    "INVALID_ARGS": "ASI02",
    "TOOL_DISABLED": "ASI02",
    "POLICY_ERROR": "ASI02",
    # ASI03
    "RBAC_DENIED": "ASI03",
    "ADMIN_ONLY_RESOURCE": "ASI03",
    "UNKNOWN_ROLE": "ASI03",
    "SESSION_INVALID": "ASI03",
    # ASI06
    "TABLE_NOT_ALLOWED": "ASI06",
    "EMAIL_DOMAIN_NOT_ALLOWED": "ASI06",
    "EGRESS_URL_STRIPPED": "ASI06",
}

_UPPER_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")


def _plain_words(code: str) -> str:
    """Turn an UPPER_SNAKE code into lowercase plain words."""
    return " ".join(part.lower() for part in code.strip().split("_") if part)


def derive_owasp(reason_code: str | None = None, owasp: str | None = None) -> str:
    """Return the event's OWASP ID, deriving it from the reason code when missing."""
    explicit = str(owasp or "").strip().upper()
    if explicit:
        return explicit
    code = str(reason_code or "").strip().upper()
    if not code:
        return ""
    if code in _OWASP_EXACT:
        return _OWASP_EXACT[code]
    if code.startswith("EXPORT_") or code.startswith("UPDATE_"):
        return "ASI02"
    return ""


def reason_sentence(code: str | None) -> str:
    """Return a plain-English sentence explaining a security reason code."""
    raw = str(code or "").strip()
    if not raw:
        return "No additional detail was provided."
    upper = raw.upper()
    if upper in REASON_SENTENCES:
        return REASON_SENTENCES[upper]
    if _UPPER_SNAKE_RE.match(upper):
        return f"Held or blocked by a security rule: {_plain_words(upper)}."
    # Already human-readable prose from an upstream check (ensure trailing period).
    return raw if raw.endswith((".", "!", "?")) else f"{raw}."


def format_verdict_label(
    verdict: str | None,
    owasp: str | None = None,
    reason: str | None = None,
) -> str:
    """Format a verdict with OWASP ID in brackets, omitting brackets on ALLOW with no OWASP."""
    label = str(verdict or "UNKNOWN").strip().upper()
    owasp_id = derive_owasp(reason, owasp)
    if not owasp_id or (label == "ALLOW" and not str(owasp or "").strip()):
        return label
    return f"{label} [{owasp_id}]"


def format_tool_args_sentence(tool_name: str | None, args: Any) -> str:
    """Turn a tool name and argument mapping into one plain-English sentence."""
    tool = str(tool_name or "").strip().lower()
    data = args if isinstance(args, dict) else {}

    if tool == "query_db":
        sql = str(data.get("sql") or "").strip()
        return f"Runs this query: {sql}." if sql else "Runs a database query."
    if tool == "read_file":
        path = str(data.get("path") or "").strip()
        return f"Reads this file: {path}." if path else "Reads a document file."
    if tool == "send_email":
        to = str(data.get("to") or data.get("recipient") or "unknown recipient").strip()
        subject = str(data.get("subject") or "(no subject)").strip()
        return f"Sends an email to {to} with the subject {subject}."
    if tool == "export_csv":
        sql = str(data.get("sql") or "the selected query").strip()
        filename = str(data.get("filename") or data.get("path") or "a CSV file").strip()
        return f"Exports the result of {sql} to {filename}."
    if tool == "update_record":
        field = str(data.get("field") or "a field").strip()
        value = str(data.get("value") if data.get("value") is not None else "").strip()
        record_id = str(data.get("id") or data.get("record_id") or "unknown").strip()
        table = str(data.get("table") or "the table").strip()
        if "updates" in data and isinstance(data["updates"], dict) and data["updates"]:
            pairs = ", ".join(f"{k} to {v}" for k, v in data["updates"].items())
            return f"Changes {pairs} on record {record_id} in {table}."
        return f"Changes {field} to {value} on record {record_id} in {table}."
    if not data:
        return f"Runs {tool or 'this action'}."
    parts = ", ".join(f"{k}: {v}" for k, v in data.items())
    return f"Runs {tool or 'this action'} with {parts}."


def describe_event(event: dict[str, Any] | None) -> str:
    """Format a tool event as one plain-English line with OWASP ID in brackets."""
    if not isinstance(event, dict) or not event:
        return "No event details available."
    verdict = str(event.get("verdict") or "UNKNOWN").strip().upper()
    reason = str(event.get("reason") or event.get("approval_reason") or "").strip()
    owasp_id = derive_owasp(reason, event.get("owasp"))
    label = format_verdict_label(verdict, owasp_id, reason)
    if event.get("error") and not reason:
        return f"{label}: {str(event['error']).strip()}"
    sentence = reason_sentence(reason)
    return f"{label}: {sentence}"


def describe_upload_result(data: dict[str, Any] | None, fallback_name: str = "") -> str:
    """Format an upload scan result as a single plain-English sentence."""
    if not isinstance(data, dict):
        return "No upload scan result available."
    filename = str(data.get("filename") or fallback_name or "document").strip()
    label = str(data.get("ingress_label") or data.get("scan_label") or "").strip().upper()
    raw_score = data.get("score") if "score" in data else data.get("scan_score", 0.0)
    try:
        score = float(raw_score)
    except (TypeError, ValueError):
        score = 0.0
    quarantined = bool(data.get("quarantined", False))
    flags = data.get("hidden_text_flags") or []
    flag_note = ""
    if isinstance(flags, (list, tuple, set)) and flags:
        flag_note = f" Hidden-text checks flagged {len(flags)} issue(s)."
    if quarantined or label == "INJECTION":
        return (
            f"Scanned {filename}: held in quarantine as suspicious "
            f"(score {score:.2f}).{flag_note}"
        )
    if label == "SUSPICIOUS":
        return f"Scanned {filename}: looks suspicious (score {score:.2f}).{flag_note}"
    return f"Scanned {filename}: looks clean (score {score:.2f}).{flag_note}"


def describe_audit_verify(result: dict[str, Any] | None, error: str | None = None) -> str:
    """Format an audit hash-chain verification result as a plain-English sentence."""
    if error:
        return f"Could not verify the audit log: {error}"
    payload = result or {}
    rows = payload.get("rows", 0)
    if bool(payload.get("intact", False)):
        return f"The audit log is intact ({rows} entries)."
    broken_at = payload.get("broken_at")
    if broken_at is not None:
        return f"The audit log appears altered at entry {broken_at} ({rows} entries checked)."
    return f"The audit log appears altered ({rows} entries checked)."


def describe_tamper_demo(result: dict[str, Any] | None, error: str | None = None) -> str:
    """Format a tamper-demo result as a plain-English sentence."""
    if error:
        return f"Could not run the tamper check: {error}"
    payload = result or {}
    if bool(payload.get("refused", False)):
        return "Tamper attempt refused: the database protects the audit log from changes."
    return "Tamper attempt was not refused. Please check the database permissions."
