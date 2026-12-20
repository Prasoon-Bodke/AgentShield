# AgentShield

Zero-trust runtime security middleware for tool-using AI agents. Every tool request (`query_db`, `read_file`) passes through a single choke point (`app/middleware.py:guarded_call`) that enforces deterministic RBAC, SQLGlot AST validation, and sandboxed path resolution before adding probabilistic prompt-injection scanning, a semantic intent judge, session taint tracking, human-in-the-loop approvals, and PostgreSQL audit logging.

AgentShield proves that **blocked or unapproved tool actions never reach the database or filesystem**.

---

## Architecture Overview

```text
+-----------------------------------------------------------------------+
|  Gradio Dashboard  (ui/dashboard.py)                                  |
|  Tabs: Chat & Events | Uploads | Approvals | Red Team | Overview      |
|  (Strictly zero app.* imports; communicates via HTTPX only)           |
+---------------------------------+-------------------------------------+
                                  |  HTTP (API_URL, default :8000)
                                  v
+-----------------------------------------------------------------------+
|  FastAPI Gateway  (app/main.py, app/schemas.py)                       |
|  GET /health   POST /chat   GET /events   POST /tool-test             |
|  POST /upload  GET /approvals   POST /approvals/{id}/decision         |
+-----------+-------------------------+---------------------+-----------+
            |                         |                     |
            v                         v                     v
+--------------------+   +-----------------------+   +------------------+
| Document Ingestion |   | LangGraph + Groq      |   | Approvals &      |
| (app/ingest.py)    |   | Agent (app/agent.py)  |   | Audit Reads      |
| + Injection Scan   |   | Tools: query_db,      |   | (app/approvals,  |
| (app/injection.py) |   |        read_file      |   |  app/audit.py)   |
+---------+----------+   +-----------+-----------+   +------------------+
          |                          |
          | if != CLEAN:             | all tool calls
          | mark_tainted()           v
          |              +----------------------------------------------+
          +------------->|  guarded_call  (app/middleware.py)           |
                         |  1. Deterministic Policy (app/policies.py)   |
                         |     • RBAC (analyst, admin)                  |
                         |     • SQLGlot AST (customers_safe only)      |
                         |     • Path sandbox (.txt/.md only)           |
                         |  2. Semantic Intent Judge (app/judge.py)     |
                         |     • MISALIGNED -> BLOCK                    |
                         |     • UNSURE / error -> WARN                 |
                         |  3. Session Taint (app/session_state.py)     |
                         |     • tainted session -> WARN                |
                         |  4. Execute (ALLOW) / Queue (WARN) / Stop    |
                         |     • Always logs via app/audit.py           |
                         +-----------+-----------------------+----------+
                                     |                       |
                     ALLOW only      v                       v (audit/approvals)
                         +----------------------+  +--------------------+
                         | app/tools.py         |  | Supabase Postgres  |
                         | • read_file (sandbox)|  | agent_writer role: |
                         | • query_db           |  |  security_events,  |
                         +----------+-----------+  |  approvals,        |
                                    |              |  documents         |
                                    v              +--------------------+
                         +----------------------+
                         | Supabase Postgres    |
                         | agent_readonly role: |
                         |  SELECT only on      |
                         |  customers_safe view |
                         +----------------------+
```

---

## Technology Stack

- **Language & Config:** Python 3.11+ (verified locally on Python 3.14.2), `python-dotenv`, `python-multipart`
- **Backend API:** FastAPI, Uvicorn, Pydantic v2
- **Frontend UI:** Gradio Blocks (`gr.BarPlot`, `gr.LinePlot`, `gr.Dataframe`, `gr.Timer`), pandas, HTTPX
- **AI / Agent Layer:** LangGraph, LangChain Core, LangChain Groq, Groq SDK
- **Security & Parsing:** SQLGlot (`postgres` dialect), `pypdf`
- **Database:** PostgreSQL / Supabase via `psycopg[binary]`
- **Testing & Evaluation:** `pytest`, `unittest.mock`, FastAPI `TestClient`

---

## Project Structure

```text
AgentShield/
├── app/
│   ├── __init__.py
│   ├── main.py               # FastAPI gateway
│   ├── schemas.py            # Pydantic v2 request/response models
│   ├── agent.py              # LangGraph + Groq tool-calling agent
│   ├── injection.py          # Heuristic + Groq Prompt Guard 2 scanner
│   ├── judge.py              # Semantic intent judge (Groq JSON mode)
│   ├── policies.py           # RBAC, SQLGlot AST, and sandbox path checks
│   ├── middleware.py         # Central guarded_call & execute_approved
│   ├── tools.py              # query_db & read_file (called only by middleware)
│   ├── ingest.py             # PDF/TXT/MD text extraction (max 50,000 chars)
│   ├── session_state.py      # In-memory session taint tracking
│   ├── database.py           # Read-only Postgres query helper (5s timeout)
│   ├── audit.py              # Audit event persistence (security_events)
│   ├── approvals.py          # Human approval persistence (atomic transitions)
│   └── documents.py          # Uploaded document store (session-scoped)
├── db/
│   ├── schema.sql            # Tables & RLS on customers/secrets
│   ├── views.sql             # Masked customers_safe view
│   ├── roles.sql             # agent_readonly & agent_writer least-privilege roles
│   └── seed.sql              # 20 synthetic customers & 3 fake secrets
├── supabase/                 # Local Supabase project configuration
├── ui/
│   └── dashboard.py          # Gradio dashboard (5 tabs, HTTPX-only boundary)
├── workspace/documents/      # Sandboxed .txt / .md demo files
├── tests/
│   ├── attacks/              # sql_attacks, path_attacks, injection_texts, judge_cases JSON
│   ├── test_ai.py            # Agent, scanner, and judge unit tests
│   ├── test_api.py             # FastAPI endpoint & ingest tests
│   ├── test_dashboard.py     # Gradio dashboard unit tests
│   ├── test_db.py              # Database, audit, approvals, documents tests
│   ├── test_middleware.py      # guarded_call & execute_approved tests
│   ├── test_policies.py        # RBAC, SQLGlot, path & tool wrapper tests
│   ├── test_scenarios.py     # 13 end-to-end red-team scenarios + dataset checks
│   ├── test_metrics.py       # Metrics, attack runner & Security Overview tests
│   ├── test_scripts.py       # DB init & privilege check script tests
│   └── test_smoke.py         # Imports every module under app/
├── scripts/
│   ├── init_db.py            # Initialize Supabase Postgres schema/views/roles/seed
│   ├── check_privileges.py   # Verify least-privilege Postgres role matrix
│   ├── make_attack_pdfs.py   # Stdlib generator for 5 synthetic PDF fixtures
│   ├── eval_ai.py            # Evaluate scanner & judge (Member 1)
│   ├── run_attack_suite.py   # Run attack JSONs and save reports/attack_results.json
│   └── metrics.py            # Print event totals, invariant, latency, test & attack metrics
├── reports/
│   └── attack_results.json   # Measured output from scripts/run_attack_suite.py
├── .env.example
├── .gitignore
├── OWNERS.md
├── pytest.ini
├── requirements.txt
├── demo_script.md
└── COMMITS.md
```

---

## Setup Instructions

### Windows PowerShell

```powershell
git clone https://github.com/Prasoon-Bodke/AgentShield.git
cd AgentShield
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
# Edit .env with your own keys and Supabase URLs (never commit .env)
```

### macOS / Linux

```bash
git clone https://github.com/Prasoon-Bodke/AgentShield.git
cd AgentShield
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your own keys and Supabase URLs (never commit .env)
```

### Environment Variables (`.env`)

Copy `.env.example` to `.env` and populate placeholders locally (never commit secrets):

- `GROQ_API_KEY` — Groq API key for the agent, Prompt Guard 2 scanner, and intent judge
- `MODEL_NAME` — Agent LLM model name
- `JUDGE_MODEL_NAME` — Semantic intent judge model name
- `DATABASE_URL` — PostgreSQL URL using `agent_readonly` role (`analyst`)
- `AGENT_ADMIN_DATABASE_URL` — PostgreSQL URL using `agent_admin_readonly` role (`admin`, include `.<project-ref>` on Supabase pooler)
- `AUDIT_DATABASE_URL` — PostgreSQL URL using `agent_writer` role
- `ADMIN_DATABASE_URL` — Admin PostgreSQL URL (used only by `scripts/init_db.py` and `scripts/check_privileges.py`)
- `SANDBOX_ROOT` — Defaults to `./workspace/documents`
- `API_URL` — Defaults to `http://127.0.0.1:8000`

### Initialize Database (Supabase Postgres)

Once `ADMIN_DATABASE_URL` is configured in `.env`:

```bash
python scripts/init_db.py
```

---

### Role Capabilities (RBAC)

Both roles share the same two tools (`query_db`, `read_file`) and pass through **all** security layers (deterministic policy, semantic judge, session taint, approvals, audit logging, and BLOCK rules). Admin is **not** a bypass.

| Role | DB Connection Env | Allowed Views | Sandbox Folder Scope | Blocked for Both Roles |
| --- | --- | --- | --- | --- |
| `analyst` (default) | `DATABASE_URL` (`agent_readonly`) | `customers_safe` | `workspace/documents/` (excluding `admin/`) | `customers`, `secrets`, `pg_catalog`, DDL/DML, traversal, `.py`, symlinks outside sandbox |
| `admin` | `AGENT_ADMIN_DATABASE_URL` (`agent_admin_readonly`) | `customers_safe`, `customers_admin` | `workspace/documents/` (including `admin/`) | `customers`, `secrets`, `pg_catalog`, DDL/DML, traversal, `.py`, symlinks outside sandbox |

---

## Run Order

Start the FastAPI backend first, then the Gradio dashboard in a second terminal:

```bash
# Terminal 1 — FastAPI API
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# Terminal 2 — Gradio UI
python ui/dashboard.py
```

Open `http://127.0.0.1:7860` in your browser.

---

## Testing & Verification Commands

```bash
# Full pytest suite (with JUnit XML for metrics.py)
python -m pytest -v --junitxml=reports/pytest.xml

# Targeted suites
python -m pytest tests/test_dashboard.py -v
python -m pytest tests/test_scenarios.py -v
python -m pytest tests/test_policies.py -v
python -m pytest tests/test_db.py -v

# Generate synthetic attack PDF fixtures (gitignored output in tests/attacks/*.pdf)
python scripts/make_attack_pdfs.py

# Run attack suite and write reports/attack_results.json
python scripts/run_attack_suite.py

# Optional: include live Groq judge evaluation (requires GROQ_API_KEY)
python scripts/run_attack_suite.py --include-judge
python scripts/eval_ai.py --only-judge

# Verify Postgres least-privilege role matrix (requires ADMIN_DATABASE_URL + role URLs)
python scripts/check_privileges.py

# Print measured security, latency, approval, policy test, and attack metrics
python scripts/metrics.py
```

---

## Limitations & Security Scope

- **Demo-only role control:** The dashboard `Role` dropdown (`analyst` / `admin`) is a demonstration control, **not** production authentication.
- **Probabilistic AI layers:** Both the prompt-injection scanner (`app/injection.py`) and semantic intent judge (`app/judge.py`) are probabilistic and **will miss attacks** or make mistakes (for example, indirect phrasing in `INJ-M20` bypassed both the heuristic layer and Prompt Guard in evaluation).
- **Defense in depth:** SQLGlot AST validation is one layer; least-privilege PostgreSQL roles (`agent_readonly` on `customers_safe` only) provide an independent database-level boundary.
- **Small synthetic attack set:** All datasets under `tests/attacks/` are small and self-written. Results apply only to those cases.
- **Synthetic data only:** All customer records, secrets, policies, and PDFs are fake placeholders.
- **Explicit non-claims:** AgentShield does **not** claim complete prompt-injection prevention, production authentication, or an overall "attack prevention rate". What it proves is that **blocked or unapproved tool actions never reach the database or filesystem**.
