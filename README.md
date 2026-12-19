# AgentShield

Zero-trust runtime security middleware for AI agents that intercepts every tool call (`query_db`, `read_file`) through `app/middleware.py:guarded_call` before execution.

## Project Objective

AgentShield protects tool-using LLM agents against prompt injection, unauthorized data access, SQL abuse, and path traversal by enforcing deterministic policy checks, semantic intent judging, session taint tracking, human-in-the-loop approvals, and audit logging behind a FastAPI boundary.

## Technology Stack

- **API & Gateway:** FastAPI, Uvicorn, Pydantic v2, python-dotenv, python-multipart
- **Frontend UI:** Gradio Blocks, HTTPX, Pandas
- **AI / Agent Layer:** LangGraph, LangChain Core, LangChain Groq, Groq SDK
- **Security & Parsing:** SQLGlot, PyPDF
- **Database:** PostgreSQL / Supabase via `psycopg[binary]` (in-memory fakes currently wired in skeleton)
- **Testing:** Pytest

## Architecture Overview

```text
Gradio UI (ui/dashboard.py)
        │  HTTPX (API_URL)
        ▼
FastAPI Gateway (app/main.py)
        │
        ├── POST /chat ──► LangGraph Agent (app/agent.py)
        │                        │  (query_db, read_file)
        │                        ▼
        │                 Middleware Choke Point (app/middleware.py:guarded_call)
        │                   • RBAC / SQL / Path policy (app/policies.py)
        │                   • Semantic intent judge (app/judge.py)
        │                   • Taint check (app/session_state.py)
        │                   • Tool execution (app/tools.py)
        │                   • Audit & approvals (app/audit.py, app/approvals.py)
        │
        ├── GET /events ────────► Audit store (app/audit.py)
        └── POST /tool-test ────► Middleware choke point
```

## Current Implementation Status

- **Implemented:** Project skeleton, pinned dependencies, smoke tests, LangGraph + Groq agent (`app/agent.py`, mocked tests in `tests/test_ai.py`), FastAPI routes (`GET /health`, `POST /chat`, `GET /events`, `POST /tool-test`), Pydantic v2 schemas (`app/schemas.py`), and RBAC/path validation policies (`app/policies.py`, `tests/test_policies.py`).
- **Stub / In-memory fake:** `validate_sql`, `middleware.py`, `injection.py`, `judge.py`, `tools.py`, `ingest.py`, `session_state.py`, `database.py`, `audit.py`, `approvals.py`, `documents.py`, `/upload`, `/approvals`, `db/*.sql`, `ui/dashboard.py`, and `scripts/*`.

## Project Structure

```text
AgentShield/
├── app/
│   ├── __init__.py
│   ├── main.py            # FastAPI gateway
│   ├── schemas.py         # Pydantic v2 API models
│   ├── agent.py           # LangGraph + Groq tool-calling agent
│   ├── injection.py       # Prompt-injection scanner (stub)
│   ├── judge.py           # Semantic intent judge (stub)
│   ├── policies.py        # RBAC, path validation, SQL validation stub
│   ├── middleware.py      # Central guarded_call choke point (stub)
│   ├── tools.py           # Underlying tool implementations (stub)
│   ├── ingest.py          # Document text extraction (stub)
│   ├── session_state.py   # Session taint tracking (in-memory stub)
│   ├── database.py        # Read-only DB helper (in-memory fake)
│   ├── audit.py           # Audit event store (in-memory fake)
│   ├── approvals.py       # Human approval store (in-memory fake)
│   └── documents.py       # Uploaded document store (in-memory fake)
├── db/                    # PostgreSQL schema, views, roles, seed (TODO M3)
├── ui/
│   └── dashboard.py       # Gradio dashboard (TODO M4)
├── workspace/documents/   # Sandboxed sample .txt / .md documents
├── tests/                 # Pytest unit, smoke, and scenario tests
├── scripts/               # DB init, privilege check, eval, metrics (TODO)
├── .env.example
├── .gitignore
├── OWNERS.md
├── pytest.ini
├── requirements.txt
└── demo_script.md
```

## Setup (Windows PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
# Fill in your values inside .env (never commit .env)
```

> Verified locally on Python 3.14.2.

## Setup (macOS / Linux)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
# Fill in your values inside .env (never commit .env)
```

## Initialize Database

```bash
python scripts/init_db.py
```

## Run API

```bash
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

## Run UI

```bash
python ui/dashboard.py
```

## Run Tests

```bash
python -m pytest -v
```
