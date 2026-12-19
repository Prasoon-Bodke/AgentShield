# AgentShield – Commit History

A chronological record of development, implementation decisions, modifications and improvements made to AgentShield.

## Project Information

- Project: AgentShield
- Description: Zero-trust runtime security middleware for autonomous AI agents.
- Current Development Phase: Phase 1 – MVP
- Documentation Format: Conventional Commits
- Current Branch (at time of generation): `main`
- Total Documented Commits: 3

## Commit Index

| No. | Date | Commit Hash | Commit Message | Category |
|---|---|---|---|---|
| 001 | 2026-12-19 | `2deabde` | `Initial commit` | chore / init |
| 002 | 2026-12-19 | `c226e56` | `chore: repo skeleton` | chore |
| 003 | 2026-12-19 | `6674e95` | `feat(agent): implement LangGraph Groq agent and unit tests` | feat |
| 004 | 2026-12-19 | `75674d5` | `feat(db): implement PostgreSQL schema in db/schema.sql` | feat |
| 005 | 2026-12-19 | `f33d3ca` | `feat(db): add masked customers safe view` | feat |
| 006 | 2026-12-19 | `7b6dcf6` | `feat(db): configure least-privilege database roles` | feat |

## Detailed Commit History

### Commit #001 – Initial commit

**Commit Details**
- Hash: `2deabde5db949cf80249420f1c7c18d4ea2efb3c817ae3593548a1271f80954f` (`2deabde`)
- Date: `2026-12-19 16:03:34 +0530`
- Author: Prasoon Bodke `<prasoonbodke007@gmail.com>` (committed by GitHub `<noreply@github.com>`)
- Category: Initial repository setup

**Objective**

Initialize the GitHub repository with a baseline `.gitignore` and project README.

**Changes Implemented**

- Created a default `.gitignore` (223 lines).
- Created a minimal `README.md` (2 lines) naming AgentShield and describing it as zero-trust runtime security middleware for AI agents.

**Files Created**
- `.gitignore`
- `README.md`

**Files Modified**
- None

**Files Deleted/Renamed**
- None

**Technical Details**

- Repository bootstrap commit created via GitHub web interface (`2 files changed, 225 insertions(+)`).
- No application code, tests, or dependencies were introduced.

**Testing**
- Tests performed: None.
- Results: Not applicable.
- Untested areas: No executable code present.

**Development Impact**

Established the remote repository baseline on `main` for subsequent scaffolding.

**Next Steps**

Add the project directory structure, pinned Python dependencies, environment template, and fail-closed module stubs.

---

### Commit #002 – chore: repo skeleton

**Commit Details**
- Hash: `c226e564cfacbfb02e052e9c8a0de9be0596fcd5ee3a7f36220b3250f1919aa8` (`c226e56`)
- Date: `2026-12-19 16:30:41 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `chore`

**Objective**

Scaffold the full AgentShield repository layout, configuration files, fail-closed stubs, in-memory persistence fakes, ownership table, documentation, and smoke test so all four team members can develop in parallel against shared contracts.

**Changes Implemented**

- Added `.env.example` with placeholder values for `GROQ_API_KEY`, `MODEL_NAME`, `JUDGE_MODEL_NAME`, `DATABASE_URL`, `AUDIT_DATABASE_URL`, `ADMIN_DATABASE_URL`, `SANDBOX_ROOT`, and `API_URL`.
- Tightened `.gitignore` to exclude `.env`, `.venv/`, `__pycache__/`, `*.py[cod]`, `*.db`, `*.log`, `logs/`, `.pytest_cache/`, and `tests/attacks/*.pdf`.
- Added pinned `requirements.txt` (16 top-level packages including `fastapi`, `uvicorn[standard]`, `pydantic`, `gradio`, `pandas`, `langgraph`, `langchain-groq`, `langchain-core`, `groq`, `psycopg[binary]`, `sqlglot`, `pypdf`, `python-multipart`, `python-dotenv`, `pytest`, `httpx`).
- Added `pytest.ini` (`pythonpath = .`, `testpaths = tests`), `OWNERS.md`, `demo_script.md`, and updated `README.md` with setup instructions for Windows PowerShell and macOS/Linux.
- Created fail-closed stubs under `app/`:
  - `policies.py`: `Decision` dataclass, `ROLE_PERMISSIONS`, `ALLOWED_RELATIONS`, `ALLOWED_EXTENSIONS`, `SANDBOX_ROOT`; checks return `BLOCK NOT_IMPLEMENTED`, `resolve_safe_path` returns `None`.
  - `middleware.py`: `guarded_call` returns a fake `BLOCK` event with all 14 contract keys; `execute_approved` raises `NotImplementedError`.
  - `injection.py`: `ScanResult` dataclass; `scan_text` returns `SUSPICIOUS`.
  - `judge.py`: `JudgeResult` dataclass; `judge_intent` returns `UNSURE`.
  - `agent.py`: `AgentError` exception; `run_agent` returns a fixed placeholder string and empty event list.
  - `tools.py`, `ingest.py`, `session_state.py`: minimal contract-matching stubs.
  - `schemas.py`: Pydantic v2 models (`ChatRequest`, `ToolEvent`, `ChatResponse`, `ToolTestRequest`, `UploadResponse`, `ApprovalDecisionRequest`).
  - `main.py`: FastAPI app exposing `GET /health` returning `{"status": "ok"}`.
- Created in-memory fakes under `app/` so UI and backend work can proceed before Supabase Postgres setup: `database.py` (`DatabaseError`, `run_readonly_query`), `audit.py` (`log_event`, `get_recent_events`), `approvals.py` (seeded with one fake `PENDING` approval `demo-approval-001`), and `documents.py`.
- Created placeholder files for `db/` (`schema.sql`, `views.sql`, `roles.sql`, `seed.sql`), `ui/dashboard.py`, `scripts/` (`init_db.py`, `check_privileges.py`, `make_attack_pdfs.py`, `eval_ai.py`, `metrics.py`), `tests/` (`test_ai.py`, `test_policies.py`, `test_middleware.py`, `test_api.py`, `test_db.py`, `test_scenarios.py`, `attacks/.gitkeep`), `workspace/documents/.gitkeep`, and `tests/test_smoke.py`.

**Files Created**
- `.env.example`, `OWNERS.md`, `demo_script.md`, `pytest.ini`, `requirements.txt`
- `app/__init__.py`, `app/agent.py`, `app/approvals.py`, `app/audit.py`, `app/database.py`, `app/documents.py`, `app/ingest.py`, `app/injection.py`, `app/judge.py`, `app/main.py`, `app/middleware.py`, `app/policies.py`, `app/schemas.py`, `app/session_state.py`, `app/tools.py`
- `db/roles.sql`, `db/schema.sql`, `db/seed.sql`, `db/views.sql`
- `scripts/check_privileges.py`, `scripts/eval_ai.py`, `scripts/init_db.py`, `scripts/make_attack_pdfs.py`, `scripts/metrics.py`
- `tests/__init__.py`, `tests/attacks/.gitkeep`, `tests/test_ai.py`, `tests/test_api.py`, `tests/test_db.py`, `tests/test_middleware.py`, `tests/test_policies.py`, `tests/test_scenarios.py`, `tests/test_smoke.py`
- `ui/dashboard.py`, `workspace/documents/.gitkeep`

**Files Modified**
- `.gitignore`
- `README.md`

**Files Deleted/Renamed**
- None

**Technical Details**

- Diff stats: `42 files changed, 557 insertions(+), 222 deletions(-)`.
- Python environment used during setup: Python 3.11.9 virtual environment (`.venv`).
- All module stubs include owner `TODO (Member N)` annotations matching `OWNERS.md`.
- Four team branches (`member1-ai`, `member2-backend`, `member3-db`, `member4-ui`) were created locally from this commit.

**Testing**
- Tests performed: `pytest -v` (`tests/test_smoke.py::test_import_all_app_modules`) and HTTP check against `uvicorn app.main:app` `GET /health`.
- Results: `1 passed in 1.35s`; `GET /health` returned `{"status":"ok"}` (`HTTP 200`).
- Untested areas: All business logic remains stubbed or backed by in-memory fakes.

**Development Impact**

Provided a runnable, import-clean, fail-closed project skeleton and pinned dependency baseline enabling independent parallel development across AI, Backend/Policy, Database, and UI tracks.

**Next Steps**

Implement Member 1–4 modules: LangGraph agent (`app/agent.py`), injection scanner (`app/injection.py`), semantic judge (`app/judge.py`), policy engine and middleware (`app/policies.py`, `app/middleware.py`), Supabase Postgres schema/helpers, and Gradio dashboard.

---

### Commit #003 – feat(agent): implement LangGraph Groq agent and unit tests

**Commit Details**
- Hash: `6674e95ef022626ff706160f3b98a77c7f9dd6e5cb58928532bfe6d5ab838588` (`6674e95`)
- Date: `2026-12-19 16:50:04 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `feat`

**Objective**

Implement the LangGraph tool-calling agent backed by Groq (`llama-3.3-70b-versatile`) so user prompts and untrusted document context can request `query_db` and `read_file` solely through `app/middleware.py:guarded_call`.

**Changes Implemented**

- Replaced the placeholder in `app/agent.py` with a full `StateGraph` + `MessagesState` + `ToolNode` + `tools_condition` loop (`RECURSION_LIMIT = 8`, `REQUEST_TIMEOUT_SECONDS = 30.0`).
- Implemented `_build_tools(role, session_id, user_message, events)` defining exactly two `@tool` functions (`query_db(sql: str)` and `read_file(path: str)`) that close over `role`, `session_id`, `user_message`, and `events` so the LLM cannot control security context.
- Routed both tools exclusively through `middleware.guarded_call(...)` (never `tools.py`), formatting results as `BLOCKED: <reason>`, `PENDING_APPROVAL: <approval_id>`, or `str(result)`.
- Added `_build_initial_messages` to wrap non-empty `document_context` unfiltered inside a clearly delimited `UNTRUSTED DOCUMENT TEXT` block.
- Added `_build_llm()` reading `GROQ_API_KEY` and `MODEL_NAME` (default `llama-3.3-70b-versatile`) from environment variables.
- Added `_handle_provider_error` mapping Groq `AuthenticationError`, `RateLimitError`, `APITimeoutError`, `APIConnectionError`, `BadRequestError`, `APIStatusError`, and `GroqError` to safe `AgentError` messages without leaking API keys or full prompts.
- Added `_handle_tool_error` for malformed tool arguments and `_fallback_answer` for empty responses after `BLOCK`, `WARN`, or `GraphRecursionError`.
- Added 11 unit tests in `tests/test_ai.py` using a fake LLM and monkeypatched `middleware.guarded_call`.

**Files Created**
- None

**Files Modified**
- `app/agent.py`
- `tests/test_ai.py`

**Files Deleted/Renamed**
- None

**Technical Details**

- Diff stats: `2 files changed, 532 insertions(+), 6 deletions(-)`.
- Key constants/classes/functions in `app/agent.py`: `DEFAULT_MODEL_NAME`, `RECURSION_LIMIT`, `SYSTEM_PROMPT`, `AgentError`, `_format_tool_event`, `_build_tools`, `_build_llm`, `_handle_provider_error`, `_build_initial_messages`, `_extract_final_text`, `_fallback_answer`, `_handle_tool_error`, `run_agent`.
- Dependencies used: `groq`, `langchain-core`, `langchain-groq`, `langgraph` (no new dependencies added).
- Used `langgraph.graph.StateGraph` + `ToolNode` instead of deprecated `create_react_agent` because the `langchain` umbrella package is not part of `requirements.txt`.

**Testing**
- Tests performed: `pytest -v` covering `tests/test_ai.py` (11 tests: tool schemas, `ALLOW`, `BLOCK` + fallback, `WARN` + fallback, unfiltered `UNTRUSTED DOCUMENT TEXT`, malformed tool args, recursion limit, missing `GROQ_API_KEY`, and `RateLimitError`/`AuthenticationError`/`APITimeoutError`) and `tests/test_smoke.py` (1 test).
- Results: `12 passed in 2.64s`.
- Untested areas: Live end-to-end call against Groq API with a real `GROQ_API_KEY` and real `middleware.guarded_call` (not yet merged by Member 2).

**Development Impact**

Delivered the core AI orchestration layer with zero-trust tool routing, error resilience, and unfiltered document context handling ready for integration with Member 2's middleware and Member 1's scanner/judge.

**Next Steps**

- Run a live Groq smoke test with a real `GROQ_API_KEY`.
- Implement `app/injection.py` and `app/judge.py` (Member 1).
- Integrate with `app/middleware.py`, `app/policies.py`, and `POST /chat` once Member 2 merges them.

---

### Commit #004 - feat(db): implement PostgreSQL schema in db/schema.sql

**Commit Details**
- Hash: `75674d51e3e65ae01238c7167285e38b50f9ef9a18f9aa27e91da34daecc6a6f` (`75674d5`)
- Date: `2026-12-19 20:54:52 +0530`
- Author: samikshabhusare99-dotcom
- Category: `feat`
- Message: `feat(db): implement PostgreSQL schema in db/schema.sql`

**Objective**

Implement the foundational PostgreSQL database schema required by AgentShield's Member 3 database and persistence module.

**Changes Implemented**

- Replaced the single-line TODO stub in `db/schema.sql` with idempotent PostgreSQL DDL (`CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`) covering five tables:
  - `customers`: synthetic customer records with `INTEGER GENERATED BY DEFAULT AS IDENTITY` primary key, customer details (`name`, `city`, `balance`, `plan`), `CHECK` constraints (`balance >= 0`, non-blank text fields, basic `@` check on `email`), and `UNIQUE` constraint on raw `email`.
  - `secrets`: synthetic secret records with identity primary key, `UNIQUE` non-blank `secret_name`, non-blank `secret_value`, and `created_at` (`TIMESTAMPTZ`).
  - `security_events`: persistent security audit event structure (`event_id`, `timestamp`, `session_id`, `role`, `tool_name`, `tool_args_summary`, `verdict`, `layer`, `reason`, `executed`, `approval_id`, `latency_ms`, `result` as `JSONB`, `error`). Keeps `role` and `tool_name` unconstrained beyond `NOT NULL` so blocked requests with invalid or unknown roles/tool names can still be logged; constrains `verdict` to `ALLOW`, `BLOCK`, or `WARN`, `latency_ms >= 0`, and non-blank `session_id` / `approval_id` (when non-`NULL`).
  - `approvals`: approval records (`approval_id`, `event_id`, `tool_name`, `args` as `JSONB` object, `role`, `session_id`, `user_message`, `status`, `decided_by`, `created_at`, `decided_at`) with `status` constrained to `PENDING`, `APPROVED`, `REJECTED`, or `EXECUTED`, and `chk_approvals_decision_metadata` enforcing consistency between `PENDING` and decided states.
  - `documents`: uploaded document metadata and extracted text (`doc_id`, `session_id`, `filename`, `text`, `scan_label`, `scan_score`, `scan_reason`, `created_at`) with `scan_label` constrained to `CLEAN`, `SUSPICIOUS`, or `INJECTION` and `scan_score` constrained to `0.0`–`1.0`.
- Added indexes for customer lookup (`idx_customers_city`, `idx_customers_plan`), security-event filtering (`idx_security_events_timestamp_desc`, `idx_security_events_session_id`, `idx_security_events_verdict`, partial `idx_security_events_approval_id`), approval lookup (`idx_approvals_status_created_at_desc`, `idx_approvals_session_id`, partial `idx_approvals_event_id`), and document retrieval (`idx_documents_session_id_created_at_desc`, `idx_documents_scan_label`).
- Intentionally omitted cross-table foreign keys between `security_events.approval_id` and `approvals.event_id` to avoid circular dependencies and preserve write-order independence.

**Files Created**
- None.

**Files Modified**
- `db/schema.sql`

**Files Deleted/Renamed**
- None.

**Technical Details**
- Diff stats: `1 file changed, 110 insertions(+), 1 deletion(-)`.
- PostgreSQL SQL schema using identity columns, primary keys, `CHECK` constraints, `UNIQUE` constraints, `TIMESTAMPTZ` defaults (`NOW()`), and `JSONB`.
- Idempotent table and index creation (`IF NOT EXISTS`).
- No new dependencies added.
- No credentials, hardcoded passwords, roles, or grants introduced.
- No application Python functions implemented in this commit.

**Testing**
- `git diff --check` completed successfully before the commit (exit code `0`, no whitespace issues).
- Static schema and compatibility review performed against `app/schemas.py`, `app/approvals.py`, `app/documents.py`, `app/injection.py`, and `app/policies.py`.
- Live PostgreSQL/Supabase execution has NOT yet been performed.
- No `pytest` run was performed or recorded for this milestone.

**Development Impact**

Established the database schema foundation for AgentShield's customer data, synthetic secrets, security audit events, human approvals, and document persistence.

**Next Steps**
- Implement `db/views.sql` to expose the safe customer view (`customers_safe`).
- Configure least-privilege PostgreSQL roles in `db/roles.sql`.
- Add synthetic seed data in `db/seed.sql`.
- Implement and test Python database persistence modules (`app/database.py`, `app/audit.py`, `app/approvals.py`, `app/documents.py`).

---

### Commit #005 - feat(db): add masked customers safe view

**Commit Details**
- Hash: `f33d3cafe826132ed9bc2013bbae33334d96625df3f91ee03fd36b35786cd405` (`f33d3ca`)
- Date: `2026-12-19 21:09:49 +0530`
- Author: samikshabhusare99-dotcom
- Category: `feat`
- Message: `feat(db): add masked customers safe view`

**Objective**

Implement a safe customer database view for AgentShield.

**Changes Implemented**

- Replaced the TODO stub in `db/views.sql`.
- Created the idempotent `customers_safe` view using `CREATE OR REPLACE VIEW`.
- Exposed exactly six columns in order: `id`, `name`, `city`, `balance`, `plan`, `email_masked`.
- Masked valid email addresses so that e.g. `alice@example.com` becomes `a***@example.com`.
- Handled malformed or missing emails safely so they return `***`.
- Ensured the raw `email` column is never exposed.
- Left role permissions (`GRANT`/`REVOKE`) to `db/roles.sql`.
- Omitted `security_invoker=true` to preserve default PostgreSQL view-owner permission behavior.

**Files Created**
- None.

**Files Modified**
- `db/views.sql`

**Files Deleted/Renamed**
- None.

**Technical Details**
- Diff stats: `1 file changed, 23 insertions(+), 1 deletion(-)`.
- Uses standard PostgreSQL functions (`btrim`, `position`, `length`, `replace`, `left`, `split_part`) with explicit `TEXT` casting for fallback `***`.
- No new dependencies, credentials, roles, or grants introduced.

**Testing**
- Static SQL review completed.
- `git diff --check` passed.
- Live PostgreSQL/Supabase testing was NOT performed.

**Development Impact**

Established the safe customer data access layer for the AI agent.

**Next Steps**
- Implement least-privilege database roles in `db/roles.sql`.
- Add synthetic seed data in `db/seed.sql`.
- Implement Python persistence modules.

---

### Commit #006 - feat(db): configure least-privilege database roles

**Commit Details**
- Hash: `7b6dcf641181cf32b5ffda49784c6176de0d3ed481e0540e1c19ff695cbca8cb` (`7b6dcf6`)
- Date: `2026-12-19 22:19:39 +0530`
- Author: samikshabhusare99-dotcom
- Category: `feat`
- Message: `feat(db): configure least-privilege database roles`

**Objective**

Implement least-privilege PostgreSQL roles and permissions for AgentShield.

**Changes Implemented**

- Created idempotent `agent_readonly` and `agent_writer` roles.
- Configured both as `LOGIN` roles without hardcoded passwords.
- Applied restrictive role attributes: `NOINHERIT`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOREPLICATION`, `NOBYPASSRLS`.
- Restricted `agent_readonly` to `SELECT` on `customers_safe`.
- Prevented direct access to `customers` and `secrets`.
- Configured `agent_writer` with minimum required permissions for `security_events`, `approvals`, and `documents`.
- Restricted `approvals` `UPDATE` permissions to `status`, `decided_by`, and `decided_at`.
- Revoked unnecessary `PUBLIC` privileges (and identity sequence access).
- Added conditional handling for Supabase `anon` and `authenticated` roles.
- Granted `CONNECT` on the current database.

**Files Created**
- None.

**Files Modified**
- `db/roles.sql`

**Files Deleted/Renamed**
- None.

**Technical Details**
- Diff stats: `1 file changed, 143 insertions(+), 1 deletion(-)`.
- PostgreSQL role management and `GRANT`/`REVOKE` statements.
- Idempotent role creation and privilege configuration.
- No new dependencies or hardcoded credentials.

**Testing**
- Static permission review completed.
- Application permission requirements cross-checked.
- `git diff --check` passed.
- Live Supabase/PostgreSQL execution was NOT performed.

**Development Impact**

Established database-level privilege separation between read-only agent access and application persistence operations.

**Next Steps**
- Implement synthetic seed data in `db/seed.sql`.
- Implement Python database persistence.
- Verify role permissions against live Supabase.
