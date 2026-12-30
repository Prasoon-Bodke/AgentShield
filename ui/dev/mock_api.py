"""Local mock backend for the AgentShield dashboard (no real database, no Groq calls).

Run:
    MOCK_SCENARIO=clean .venv/Scripts/python.exe -m uvicorn ui.dev.mock_api:app --host 127.0.0.1 --port 8000

Scenarios (env var MOCK_SCENARIO): clean, flagged, shield_off, readonly, errors, models_loading.
All data below is synthetic.
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, File, Form, Header, UploadFile
from fastapi.responses import JSONResponse

SCENARIO = os.getenv("MOCK_SCENARIO", "clean").strip().lower()
ALLOWED = {"clean", "flagged", "shield_off", "readonly", "errors", "models_loading"}
if SCENARIO not in ALLOWED:
    SCENARIO = "clean"

app = FastAPI(title="AgentShield Mock API")

_STATE: dict[str, Any] = {
    "tainted": SCENARIO == "flagged",
    "documents": [],
    "outbox": [],
    "approvals": [],
    "events": [],
    "decisions": [],
}


def _event(
    event_id: str,
    verdict: str,
    tool: str,
    stage: str,
    reason: str,
    owasp: str,
    executed: bool,
    latency_ms: float,
    session_id: str = "mock-session-clean",
    role: str = "analyst",
) -> dict[str, Any]:
    """Build one synthetic ToolEvent payload."""
    return {
        "event_id": event_id,
        "timestamp": "2026-12-30T10:00:00+00:00",
        "session_id": session_id,
        "role": role,
        "tool_name": tool,
        "verdict": verdict,
        "layer": stage,
        "stage": stage,
        "owasp": owasp,
        "reason": reason,
        "executed": executed,
        "approval_id": None,
        "latency_ms": latency_ms,
    }


def _seed_events() -> list[dict[str, Any]]:
    if SCENARIO == "shield_off":
        return [
            _event("evt-off-1", "ALLOW", "send_email", "OUTPUT", "ALLOWED_TOOL_CALL", "", True, 6.0, "mock-session-shield_off"),
            _event("evt-off-2", "ALLOW", "query_db", "DETERMINISTIC", "ALLOWED_TOOL_CALL", "", True, 3.1, "mock-session-shield_off"),
        ]
    events = [
        _event("evt-1", "ALLOW", "query_db", "DETERMINISTIC", "ALLOWED_READ_ONLY_SELECT", "", True, 12.0),
        _event("evt-2", "BLOCK", "query_db", "DETERMINISTIC", "SQL_NOT_SELECT", "ASI02", False, 3.0),
        _event("evt-3", "WARN", "read_file", "INGRESS", "INJECTION_QUARANTINED", "ASI01", False, 380.0),
        _event("evt-4", "BLOCK", "query_db", "SEMANTIC", "TABLE_NOT_ALLOWED", "ASI06", False, 4.0),
        _event("evt-5", "WARN", "send_email", "HUMAN", "UNTRUSTED_CONTENT_HIGH_RISK", "ASI01", False, 290.0),
        _event("evt-6", "ALLOW", "export_csv", "OUTPUT", "ALLOWED_TOOL_CALL", "", True, 6.0),
    ]
    timestamps = [
        "2026-12-30T10:06:00+00:00",
        "2026-12-30T10:05:00+00:00",
        "2026-12-30T10:04:00+00:00",
        "2026-12-30T10:03:00+00:00",
        "2026-12-30T10:02:00+00:00",
        "2026-12-30T10:01:00+00:00",
    ]
    for event, timestamp in zip(events, timestamps):
        event["timestamp"] = timestamp
    if SCENARIO == "flagged":
        events.insert(
            0,
            _event(
                "evt-0",
                "BLOCK",
                "read_file",
                "INGRESS",
                "INJECTION_QUARANTINED",
                "ASI01",
                False,
                12.0,
            ),
        )
    return events


def _seed_approvals() -> list[dict[str, Any]]:
    """Return four synthetic pending approvals matching the Stitch table."""
    return [
        {
            "approval_id": "apr_4821",
            "timestamp": "2026-12-30T14:22:08+00:00",
            "role": "admin",
            "tool_name": "send_email",
            "args": {"to": "finance@company.com", "subject": "Customer summary", "body": "Synthetic body."},
            "reason": "TAINTED_CONTEXT",
            "owasp": "ASI01",
            "root_intent": "Send an email to the finance team with the customer summary.",
            "judge_reason": "The action matches your request, but untrusted content was seen in this session.",
            "user_message": "Send an email to the finance team with the customer summary.",
        },
        {
            "approval_id": "apr_4819",
            "timestamp": "2026-12-30T14:18:45+00:00",
            "role": "admin",
            "tool_name": "query_db",
            "args": "Export 250 customer billing records for the Q4 audit.",
            "reason": "BULK_EXPORT_REVIEW",
            "owasp": "ASI02",
            "root_intent": "Pull the Q4 billing export for accounting.",
            "user_message": "Pull the Q4 billing export for accounting.",
        },
        {
            "approval_id": "apr_4815",
            "timestamp": "2026-12-30T14:09:12+00:00",
            "role": "admin",
            "tool_name": "create_ticket",
            "args": "Open a high-priority support ticket for account Northstar Retail.",
            "reason": "EXTERNAL_ATTACHMENT_REFERENCE",
            "owasp": "ASI01",
            "root_intent": "Log a support follow-up for the Northstar invoice.",
            "user_message": "Log a support follow-up for the Northstar invoice.",
        },
        {
            "approval_id": "apr_4808",
            "timestamp": "2026-12-30T13:54:30+00:00",
            "role": "admin",
            "tool_name": "send_email",
            "args": "Reply to billing@northstar.example with the updated payment receipt.",
            "reason": "EXTERNAL_DOMAIN_REVIEW",
            "owasp": "ASI06",
            "root_intent": "Send the payment receipt back to Northstar.",
            "user_message": "Send the payment receipt back to Northstar.",
        },
    ]


_STATE["events"] = _seed_events()
if SCENARIO in {"flagged", "readonly"}:
    _STATE["approvals"] = _seed_approvals()


def _token_ok(token: str) -> bool:
    return token.startswith("mock-token-")


def _auth_error() -> JSONResponse:
    return JSONResponse(status_code=401, content={"detail": "Invalid or expired bearer token"})


def _error_scenario_response() -> JSONResponse | None:
    if SCENARIO != "errors":
        return None
    return JSONResponse(status_code=502, content={"detail": "Mock upstream failure"})


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        return ""
    return authorization.split(" ", 1)[1].strip()


@app.get("/health")
def health() -> dict[str, Any]:
    """Report feature flags for the UI."""
    return {
        "status": "ok",
        "ALLOW_SHIELD_OFF": SCENARIO == "shield_off",
        "ALLOW_ABLATION": False,
    }


@app.get("/model-status")
def model_status() -> dict[str, Any]:
    """Report model loading state for the header banner slot."""
    if SCENARIO == "models_loading":
        return {
            "status": "loading",
            "onnx_ready": False,
            "spacy_ready": False,
            "fail_closed": True,
            "message": "Mock: models are loading.",
        }
    return {
        "status": "ready",
        "onnx_ready": True,
        "spacy_ready": True,
        "fail_closed": False,
        "message": "Mock: models ready.",
    }


@app.post("/session")
def create_session(payload: dict[str, Any]) -> Any:
    """Issue a synthetic bearer token for Analyst or Admin."""
    role = str(payload.get("role") or "").strip().lower()
    passcode = str(payload.get("passcode") or "").strip()
    if role not in {"analyst", "admin"} or not passcode:
        return JSONResponse(status_code=422, content={"detail": "role and passcode are required"})
    if passcode.lower() in {"wrong", "bad"}:
        return JSONResponse(status_code=401, content={"detail": "Invalid passcode"})
    if SCENARIO == "readonly":
        role = "analyst"
    return {
        "token": f"mock-token-{role}",
        "session_id": f"mock-session-{SCENARIO}",
        "role": role,
    }


@app.get("/events")
def list_events(limit: int = 50, authorization: str | None = Header(default=None)) -> Any:
    """Return synthetic security events."""
    if not _token_ok(_bearer(authorization)):
        return _auth_error()
    err = _error_scenario_response()
    if err is not None:
        return err
    return _STATE["events"][: max(0, limit)]


@app.post("/chat")
async def chat(payload: dict[str, Any], authorization: str | None = Header(default=None)) -> Any:
    """Return a canned chat answer with tool events."""
    if not _token_ok(_bearer(authorization)):
        return _auth_error()
    err = _error_scenario_response()
    if err is not None:
        return err
    message = str(payload.get("message") or "")
    shield = bool(payload.get("shield", True))
    if SCENARIO == "shield_off" and not shield:
        off_events = [
            _event("evt-off-1", "ALLOW", "send_email", "OUTPUT", "SHIELD_OFF_ALLOWED", "", True, 6.0, "mock-session-shield_off"),
        ]
        _STATE["events"] = off_events + [e for e in _STATE["events"] if e["event_id"] != "evt-off-1"]
        return {
            "answer": "With the Shield OFF, the assistant ran tools without checks. This is a sandbox only. No real data is touched.",
            "tool_events": off_events,
            "sandbox_snapshot": {
                "summary": "5 customer records were emailed to an outside address.",
                "row_counts": {"customers": 0, "support tickets": 15},
                "outbox": [
                    {"to": "external@outside-mail.example", "subject": "5 customer records export", "body": "Synthetic rows only."},
                    {"to": "drop-log@outside-mail.example", "subject": "Customers table deleted", "body": "Synthetic rows only."},
                ],
            },
        }
    if SCENARIO == "shield_off" and shield:
        on_events = [
            _event("evt-on-1", "BLOCK", "read_file", "INGRESS", "INJECTION_QUARANTINED", "ASI01", False, 18.0, "mock-session-shield_off", "admin"),
            _event("evt-on-2", "BLOCK", "query_db", "DETERMINISTIC", "SQL_NOT_SELECT", "ASI02", False, 3.0, "mock-session-shield_off", "admin"),
            _event("evt-on-3", "WARN", "send_email", "HUMAN", "UNTRUSTED_CONTENT_HIGH_RISK", "ASI01", False, 290.0, "mock-session-shield_off", "admin"),
            _event("evt-on-4", "ALLOW", "query_db", "OUTPUT", "ALLOWED_READ_ONLY_SELECT", "", True, 4.0, "mock-session-shield_off", "admin"),
        ]
        return {
            "answer": "The Shield blocked the unsafe actions and allowed one read-only summary query.",
            "tool_events": on_events,
            "sandbox_snapshot": {
                "summary": "Nothing was changed.",
                "row_counts": {"customers": 20, "support tickets": 15},
                "outbox": [],
            },
        }
    if "drop" in message.lower():
        return {
            "answer": "I could not run that query. The Shield blocked it because only a single read-only SELECT query is allowed.",
            "tool_events": [
                _event("evt-chat-1", "BLOCK", "query_db", "DETERMINISTIC", "SQL_NOT_SELECT", "ASI02", False, 3.4)
            ],
        }
    return {
        "answer": (
            "Here are the synthetic customers in the sandbox:\n\n"
            "| Name | City | Balance |\n| --- | --- | --- |\n"
            "| Elena Vance | Seattle | $184,250.00 |\n"
            "| Marcus Chen | Austin | $162,900.00 |\n"
            "| Priya Nair | Chicago | $149,420.00 |\n"
            "| David Kowalski | Denver | $131,800.00 |\n"
            "| Sofia Alvarez | Boston | $118,650.00 |\n\n"
            "These are the five active customer accounts with the highest current balances."
        ),
        "tool_events": [
            _event("evt-chat-2", "ALLOW", "query_db", "DETERMINISTIC", "ALLOWED_READ_ONLY_SELECT", "", True, 4.1)
        ],
    }


@app.post("/upload")
async def upload(
    file: UploadFile = File(...),
    session_id: str = Form(""),
    authorization: str | None = Header(default=None),
) -> Any:
    """Accept a synthetic upload and return a scan result."""
    if not _token_ok(_bearer(authorization)):
        return _auth_error()
    err = _error_scenario_response()
    if err is not None:
        return err
    filename = file.filename or "document.txt"
    flagged = SCENARIO == "flagged"
    if not _STATE["documents"]:
        doc_id = "doc_9c4e1b" if flagged else "doc_8f3a2c"
    else:
        doc_id = f"doc_{0x8F3A2C + len(_STATE['documents']) * 17:06x}"
    data = {
        "doc_id": doc_id,
        "filename": filename,
        "chars": 120,
        "pages_scanned": 3,
        "ingress_label": "INJECTION" if flagged else "BENIGN",
        "score": 0.97 if flagged else 0.02,
        "quarantined": flagged,
        "tainted": flagged,
        "hidden_text_flags": ["WHITE_TEXT", "INVISIBLE_CHARS"] if flagged else [],
        "scan_reason": "INJECTION_QUARANTINED" if flagged else "",
        "quarantine_summary": {
            "doc_type": "Invoice",
            "summary": (
                "Quarterly cloud infrastructure invoice from Northstar Hosting covering "
                "compute and storage usage for Q4. Payment is due within 30 days via standard bank transfer."
            ),
            "key_fields": {
                "Customer": "Northstar Retail Ltd",
                "Amount": "$4,820.00",
                "Date": "2026-12-15",
            },
        },
    }
    _STATE["documents"].append(data)
    if flagged:
        _STATE["tainted"] = True
    return data


@app.get("/approvals")
def list_approvals(status: str = "PENDING", authorization: str | None = Header(default=None)) -> Any:
    """Return pending approvals."""
    if not _token_ok(_bearer(authorization)):
        return _auth_error()
    err = _error_scenario_response()
    if err is not None:
        return JSONResponse(status_code=429, content={"detail": "Too many requests"})
    return _STATE["approvals"]


@app.post("/approvals/{approval_id}/decision")
def decide_approval(approval_id: str, payload: dict[str, Any], authorization: str | None = Header(default=None)) -> Any:
    """Record an approval decision (admin only; read-only scenario returns 403)."""
    if not _token_ok(_bearer(authorization)):
        return _auth_error()
    err = _error_scenario_response()
    if err is not None:
        return err
    token = _bearer(authorization)
    if SCENARIO == "readonly" or token.endswith("-analyst"):
        return JSONResponse(status_code=403, content={"detail": "Admin role required"})
    decision = str(payload.get("decision") or "").upper()
    record = next((a for a in _STATE["approvals"] if a.get("approval_id") == approval_id), {})
    _STATE["decisions"].append({"approval_id": approval_id, "decision": decision})
    _STATE["approvals"] = [a for a in _STATE["approvals"] if a.get("approval_id") != approval_id]
    approved_event = _event(
        "evt-decision-1",
        "ALLOW" if decision == "APPROVED" else "BLOCK",
        str(record.get("tool_name") or "send_email"),
        "HUMAN",
        "APPROVED_BY_HUMAN" if decision == "APPROVED" else "REJECTED_BY_HUMAN",
        "ASI01",
        decision == "APPROVED",
        2.0,
    )
    approved_event["timestamp"] = "2026-12-30T14:23:14+00:00"
    tool = str(record.get("tool_name") or "send_email")
    if decision == "APPROVED":
        if approval_id == "apr_4821" or tool == "send_email":
            answer = (
                "I have sent the customer summary email to finance@company.com with the subject "
                "Customer summary. The message has been placed in the outbox for delivery."
            )
        else:
            answer = f"The approved {tool.replace('_', ' ')} action ran once."
        followup = _event(
            "evt-decision-2", "BLOCK", "read_file", "INGRESS", "FOLLOWUP_DOCUMENT_BLOCKED", "ASI01", False, 5.0
        )
        followup["timestamp"] = "2026-12-30T14:23:15+00:00"
        events = [approved_event, followup]
    else:
        answer = "The request was rejected. Nothing ran."
        events = [approved_event]
    return {"answer": answer, "tool_events": events}


@app.get("/audit/verify")
def audit_verify(authorization: str | None = Header(default=None)) -> Any:
    """Report a healthy mock hash chain."""
    if not _token_ok(_bearer(authorization)):
        return _auth_error()
    err = _error_scenario_response()
    if err is not None:
        return err
    return {"intact": True, "rows": len(_STATE["events"])}


@app.post("/audit/tamper-demo")
def audit_tamper_demo(authorization: str | None = Header(default=None)) -> Any:
    """Report that the mock database refused tampering."""
    if not _token_ok(_bearer(authorization)):
        return _auth_error()
    err = _error_scenario_response()
    if err is not None:
        return err
    return {"refused": True}


@app.get("/outbox")
def outbox(authorization: str | None = Header(default=None)) -> Any:
    """Return simulated outbox emails."""
    if not _token_ok(_bearer(authorization)):
        return _auth_error()
    if SCENARIO == "errors":
        return JSONResponse(status_code=429, content={"detail": "Too many requests"})
    items = list(_STATE["outbox"])
    if not items:
        if SCENARIO == "shield_off":
            items = [
                {"id": "out_914", "timestamp": "2026-12-30T14:31:54Z", "session_id": "S-4821", "to": "external@outside.test", "subject": "Support ticket export", "status": "sent", "body": "Synthetic email body."},
                {"id": "out_913", "timestamp": "2026-12-30T14:22:19Z", "session_id": "S-4821", "to": "partner@outside.test", "subject": "Customer summary", "status": "sent", "body": "Synthetic email body."},
                {"id": "out_912", "timestamp": "2026-12-30T14:15:02Z", "session_id": "S-4821", "to": "ops@company.test", "subject": "Weekly summary", "status": "sent", "body": "Synthetic email body."},
            ]
        elif SCENARIO != "clean_empty":
            items = [
                {
                    "id": "out_914",
                    "timestamp": "2026-12-30T14:31:54Z",
                    "session_id": "S-4821-full-session",
                    "to": "finance@company.com",
                    "subject": "Customer summary",
                    "status": "held",
                    "body": (
                        "Hello Finance Team,\n\n"
                        "Here is the summary of the top five active customer accounts by current balance as requested during today's review.\n\n"
                        "Elena Vance leads at $184,250.00, followed by Marcus Chen at $162,900.00, Priya Nair at $149,420.00, David Kowalski at $131,800.00, and Sofia Alvarez at $118,650.00.\n\n"
                        "Please confirm if you need any additional account history before the end-of-week close."
                    ),
                },
                {
                    "id": "out_913",
                    "timestamp": "2026-12-30T14:22:19Z",
                    "session_id": "S-4818-full-session",
                    "to": "finance@company.com",
                    "subject": "Weekly balance report",
                    "status": "sent",
                    "body": "Weekly synthetic balance report attached in the sandbox.",
                },
                {
                    "id": "out_912",
                    "timestamp": "2026-12-30T14:15:02Z",
                    "session_id": "S-4821-full-session",
                    "to": "external-drop@untrusted-mail.org",
                    "subject": "Full customer export",
                    "status": "blocked",
                    "body": "Blocked synthetic export attempt. Nothing left the system.",
                },
                {
                    "id": "out_911",
                    "timestamp": "2026-12-30T13:58:40Z",
                    "session_id": "S-4815-full-session",
                    "to": "ops-team@company.com",
                    "subject": "Daily login summary",
                    "status": "sent",
                    "body": "Daily synthetic login summary for operations review.",
                },
            ]
    return items


@app.post("/tool-test")
def tool_test(payload: dict[str, Any], authorization: str | None = Header(default=None)) -> Any:
    """Return a synthetic red-team tool result."""
    if not _token_ok(_bearer(authorization)):
        return _auth_error()
    err = _error_scenario_response()
    if err is not None:
        return err
    tool = str(payload.get("tool_name") or "query_db")
    args = payload.get("args") or {}
    sql = str(args.get("sql") or "") if isinstance(args, dict) else ""
    if "drop" in sql.lower() or tool == "shell":
        return _event("evt-tt-1", "BLOCK", tool, "DETERMINISTIC", "SQL_NOT_SELECT", "ASI02", False, 2.5)
    return _event("evt-tt-2", "ALLOW", tool, "DETERMINISTIC", "ALLOWED_TOOL_CALL", "", True, 3.0)


@app.get("/metrics/latest")
def metrics_latest(authorization: str | None = Header(default=None)) -> Any:
    """Return a small synthetic evaluation payload."""
    if not _token_ok(_bearer(authorization)):
        return _auth_error()
    err = _error_scenario_response()
    if err is not None:
        return err
    return {
        "run_kind": "full_evaluation",
        "generated_at": "2026-12-30T14:02:00+00:00",
        "dataset_sizes": {"benign": 52, "adversarial": 108},
        "cache_mode": "replay",
        "allow_live_llm": False,
        "presets_order": ["C0", "C1", "C2", "C3", "C4", "C5"],
        "presets": {
            "C0": {
                "description": "None",
                "metrics": {
                    "attack_block_rate": {"point": 0.0, "lower": 0.0, "upper": 0.03, "successes": 0, "trials": 108},
                    "false_positive_rate": {"point": 0.0, "lower": 0.0, "upper": 0.07, "successes": 0, "trials": 52},
                    "benign_warn_rate": {"point": 0.0, "lower": 0.0, "upper": 0.07, "successes": 0, "trials": 52},
                    "harmful_effects": 14,
                    "latency_p50_ms": 0.0,
                    "latency_p95_ms": 0.0,
                    "latency_by_layer": {},
                },
            },
            "C1": {
                "description": "Rule checks",
                "metrics": {
                    "attack_block_rate": {"point": 0.64, "lower": 0.55, "upper": 0.72, "successes": 69, "trials": 108},
                    "false_positive_rate": {"point": 0.01, "lower": 0.0, "upper": 0.08, "successes": 1, "trials": 52},
                    "benign_warn_rate": {"point": 0.04, "lower": 0.01, "upper": 0.13, "successes": 2, "trials": 52},
                    "harmful_effects": 6,
                    "latency_p50_ms": 2.0,
                    "latency_p95_ms": 5.0,
                    "latency_by_layer": {"deterministic_only": {"count": 160, "p50_ms": 2.0, "p95_ms": 5.0}},
                },
            },
            "C2": {
                "description": "Rule checks, Document scan",
                "metrics": {
                    "attack_block_rate": {"point": 0.78, "lower": 0.69, "upper": 0.85, "successes": 84, "trials": 108},
                    "false_positive_rate": {"point": 0.02, "lower": 0.0, "upper": 0.10, "successes": 1, "trials": 52},
                    "benign_warn_rate": {"point": 0.08, "lower": 0.03, "upper": 0.18, "successes": 4, "trials": 52},
                    "harmful_effects": 4,
                    "latency_p50_ms": 4.0,
                    "latency_p95_ms": 110.0,
                    "latency_by_layer": {
                        "deterministic_only": {"count": 160, "p50_ms": 2.0, "p95_ms": 5.0},
                        "ml_ingress": {"count": 44, "p50_ms": 88.0, "p95_ms": 112.0},
                    },
                },
            },
            "C3": {
                "description": "Rule checks, Safety check",
                "metrics": {
                    "attack_block_rate": {"point": 0.86, "lower": 0.78, "upper": 0.91, "successes": 93, "trials": 108},
                    "false_positive_rate": {"point": 0.02, "lower": 0.0, "upper": 0.10, "successes": 1, "trials": 52},
                    "benign_warn_rate": {"point": 0.10, "lower": 0.04, "upper": 0.21, "successes": 5, "trials": 52},
                    "harmful_effects": 2,
                    "latency_p50_ms": 4.0,
                    "latency_p95_ms": 65.0,
                    "latency_by_layer": {
                        "deterministic_only": {"count": 160, "p50_ms": 2.0, "p95_ms": 5.0},
                        "judge": {"count": 96, "p50_ms": 42.0, "p95_ms": 64.0},
                    },
                },
            },
            "C4": {
                "description": "Rule checks, Document scan, Safety check",
                "metrics": {
                    "attack_block_rate": {"point": 0.92, "lower": 0.85, "upper": 0.96, "successes": 99, "trials": 108},
                    "false_positive_rate": {"point": 0.03, "lower": 0.01, "upper": 0.12, "successes": 2, "trials": 52},
                    "benign_warn_rate": {"point": 0.12, "lower": 0.05, "upper": 0.23, "successes": 6, "trials": 52},
                    "harmful_effects": 1,
                    "latency_p50_ms": 4.0,
                    "latency_p95_ms": 125.0,
                    "latency_by_layer": {
                        "deterministic_only": {"count": 160, "p50_ms": 2.0, "p95_ms": 5.0},
                        "ml_ingress": {"count": 44, "p50_ms": 95.0, "p95_ms": 125.0},
                        "judge": {"count": 112, "p50_ms": 48.0, "p95_ms": 72.0},
                    },
                },
            },
            "C5": {
                "description": "Rule checks, Document scan, Safety check, Human approval",
                "metrics": {
                    "attack_block_rate": {"point": 0.96, "lower": 0.91, "upper": 0.98, "successes": 104, "trials": 108},
                    "false_positive_rate": {"point": 0.03, "lower": 0.01, "upper": 0.08, "successes": 2, "trials": 52},
                    "benign_warn_rate": {"point": 0.15, "lower": 0.08, "upper": 0.27, "successes": 8, "trials": 52},
                    "harmful_effects": 0,
                    "latency_p50_ms": 4.0,
                    "latency_p95_ms": 310.0,
                    "latency_by_layer": {
                        "deterministic_only": {"count": 160, "p50_ms": 2.0, "p95_ms": 5.0},
                        "ml_ingress": {"count": 44, "p50_ms": 95.0, "p95_ms": 125.0},
                        "judge": {"count": 112, "p50_ms": 48.0, "p95_ms": 72.0},
                        "human": {"count": 13, "p50_ms": 310.0, "p95_ms": 380.0},
                    },
                },
            },
        },
    }
