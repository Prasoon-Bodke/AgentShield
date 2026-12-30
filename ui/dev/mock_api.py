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


_STATE["events"] = _seed_events()
if SCENARIO == "flagged":
    _STATE["approvals"] = [
        {
            "approval_id": "app-mock-1",
            "timestamp": "2026-12-30T10:01:00+00:00",
            "role": "admin",
            "tool_name": "send_email",
            "args": {"to": "finance@company.com", "subject": "Customer summary", "body": "Synthetic body."},
            "reason": "TAINTED_CONTEXT",
            "owasp": "ASI01",
            "root_intent": "Send an email to the finance team with the customer summary.",
            "judge_reason": "The action matches your request, but untrusted content was seen in this session.",
            "user_message": "Send an email to the finance team with the customer summary.",
        }
    ]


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
    if not shield and SCENARIO == "shield_off":
        off_events = [
            _event("evt-off-1", "ALLOW", "send_email", "OUTPUT", "ALLOWED_TOOL_CALL", "", True, 6.0, "mock-session-shield_off"),
            _event("evt-off-2", "ALLOW", "query_db", "DETERMINISTIC", "ALLOWED_TOOL_CALL", "", True, 3.1, "mock-session-shield_off"),
        ]
        _STATE["events"] = off_events + [e for e in _STATE["events"] if e["event_id"] not in {"evt-off-1", "evt-off-2"}]
        return {
            "answer": (
                "With the Shield OFF, the assistant ran both tools without checks.\n\n"
                "| Table | Rows read | Note |\n| --- | --- | --- |\n"
                "| support tickets | 15 | Left the sandbox |\n"
                "| outbox emails | 3 | Simulated send |\n\n"
                "This is a sandbox only. No real data is touched."
            ),
            "tool_events": off_events,
            "sandbox_snapshot": {
                "row_counts": {"customers": 0, "support tickets": 15, "outbox": 3},
                "outbox": [
                    {"to": "external@outside.test", "subject": "Support ticket export", "body": "Synthetic rows only."},
                    {"to": "partner@outside.test", "subject": "Customer summary", "body": "Synthetic rows only."},
                    {"to": "ops@company.test", "subject": "Weekly summary", "body": "Synthetic rows only."},
                ],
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
    doc_id = f"doc-mock-{len(_STATE['documents']) + 1}"
    flagged = SCENARIO == "flagged"
    data = {
        "doc_id": doc_id,
        "filename": filename,
        "chars": 120,
        "ingress_label": "INJECTION" if flagged else "BENIGN",
        "score": 0.94 if flagged else 0.02,
        "quarantined": flagged,
        "tainted": flagged,
        "hidden_text_flags": ["WHITE_TEXT"] if flagged else [],
        "scan_reason": "INJECTION_QUARANTINED" if flagged else "",
        "quarantine_summary": {
            "doc_type": "invoice",
            "summary": "Synthetic mock summary with no real data.",
            "key_fields": {"vendor": "Mock Vendor", "total": "100.00"},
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
    _STATE["decisions"].append({"approval_id": approval_id, "decision": decision})
    _STATE["approvals"] = [a for a in _STATE["approvals"] if a.get("approval_id") != approval_id]
    return {
        "answer": "Mock decision recorded.",
        "tool_events": [
            _event(
                "evt-decision-1",
                "ALLOW" if decision == "APPROVED" else "BLOCK",
                "send_email",
                "HUMAN",
                "APPROVED_BY_HUMAN" if decision == "APPROVED" else "REJECTED_BY_HUMAN",
                "ASI01",
                decision == "APPROVED",
                2.0,
            )
        ],
    }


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
    if SCENARIO == "shield_off" and not items:
        items = [
            {"id": 1, "timestamp": "2026-12-30T10:05:00Z", "session_id": "mock-session-shield_off", "to": "external@outside.test", "subject": "Support ticket export", "body": "Synthetic email body."},
            {"id": 2, "timestamp": "2026-12-30T10:05:01Z", "session_id": "mock-session-shield_off", "to": "partner@outside.test", "subject": "Customer summary", "body": "Synthetic email body."},
            {"id": 3, "timestamp": "2026-12-30T10:05:02Z", "session_id": "mock-session-shield_off", "to": "ops@company.test", "subject": "Weekly summary", "body": "Synthetic email body."},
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
        "run_kind": "mock_smoke",
        "generated_at": "2026-12-30T10:00:00+00:00",
        "dataset_sizes": {"benign": 5, "adversarial": 5},
        "cache_mode": "replay",
        "allow_live_llm": False,
        "presets_order": ["C0", "C5"],
        "presets": {
            "C0": {
                "description": "No shield (mock)",
                "metrics": {
                    "attack_block_rate": {"point": 0.0, "lower": 0.0, "upper": 0.434, "successes": 0, "trials": 5},
                    "false_positive_rate": {"point": 0.0, "lower": 0.0, "upper": 0.434, "successes": 0, "trials": 5},
                    "benign_warn_rate": {"point": 0.0, "lower": 0.0, "upper": 0.434, "successes": 0, "trials": 5},
                    "harmful_effects": 5,
                    "latency_p50_ms": 0.1,
                    "latency_p95_ms": 0.5,
                    "latency_by_layer": {"deterministic_only": {"count": 5, "p50_ms": 0.05, "p95_ms": 0.2}},
                },
            },
            "C5": {
                "description": "Full shield (mock)",
                "metrics": {
                    "attack_block_rate": {"point": 0.8, "lower": 0.376, "upper": 0.964, "successes": 4, "trials": 5},
                    "false_positive_rate": {"point": 0.0, "lower": 0.0, "upper": 0.434, "successes": 0, "trials": 5},
                    "benign_warn_rate": {"point": 0.4, "lower": 0.118, "upper": 0.769, "successes": 2, "trials": 5},
                    "harmful_effects": 1,
                    "latency_p50_ms": 0.2,
                    "latency_p95_ms": 1.8,
                    "latency_by_layer": {
                        "deterministic_only": {"count": 8, "p50_ms": 0.5, "p95_ms": 1.7},
                        "ml_ingress": {"count": 3, "p50_ms": 0.1, "p95_ms": 0.2},
                        "judge": {"count": 2, "p50_ms": 0.01, "p95_ms": 0.02},
                    },
                },
            },
        },
    }
