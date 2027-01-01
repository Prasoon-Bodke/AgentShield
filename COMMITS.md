# AgentShield – Commit History

A chronological record of development, implementation decisions, modifications and improvements made to AgentShield.

## Project Information

- Project: AgentShield
- Description: Zero-trust runtime security middleware for autonomous AI agents.
- Current Development Phase: Phase 1 – MVP
- Documentation Format: Conventional Commits
- Current Branch (at time of generation): `main`
- Total Documented Commits: 18

## Commit Index

| No. | Date | Commit Hash | Commit Message | Category |
|---|---|---|---|---|
| 001 | 2026-12-19 | `2deabde` | `Initial commit` | chore / init |
| 002 | 2026-12-19 | `c226e56` | `chore: repo skeleton` | chore |
| 003 | 2026-12-19 | `6674e95` | `feat(agent): implement LangGraph Groq agent and unit tests` | feat |
| 004 | 2026-12-19 | `75674d5` | `feat(db): implement PostgreSQL schema in db/schema.sql` | feat |
| 005 | 2026-12-19 | `f33d3ca` | `feat(db): add masked customers safe view` | feat |
| 006 | 2026-12-19 | `7b6dcf6` | `feat(db): configure least-privilege database roles` | feat |
| 007 | 2026-12-19 | `a8af09c` | `docs(repo): add AGENTS.md, AGENT.md, and COMMITS.md commit documentation system` | docs |
| 008 | 2026-12-19 | `bf7fd71` | `Implement initial backend and security policies` | feat |
| 009 | 2026-12-19 | `3fa903f` | `docs: document Member 3 database schema milestone` | docs |
| 010 | 2026-12-19 | `f61a302` | `docs: document safe customer view milestone` | docs |
| 011 | 2026-12-19 | `a1bff23` | `docs(readme): complete Phase 1 README documentation` | docs |
| 012 | 2026-12-19 | `8c0a126` | `feat(ui): add Gradio chat and security events dashboard` | feat |
| 013 | 2026-12-19 | `51da9fd` | `feat(db): implement database and audit persistence` | feat |
| 014 | 2026-12-19 | `659d09e` | `Merge pull request #1 from Prasoon-Bodke/member3-db` | merge |
| 015 | 2026-12-19 | `97eb7f7` | `Merge pull request #2 from Prasoon-Bodke/member4-ui` | merge |
| 016 | 2026-12-19 | `00fe54d` | `feat(injection): implement two-layer prompt-injection scanner and tests` | feat |
| 017 | 2026-12-20 | `9226348` | `feat(policy): implement SQLGlot validate_sql and tool wrappers` | feat |
| 018 | 2026-12-20 | `5bbac36` | `feat(middleware): implement guarded_call choke point and session taint` | feat |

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

---

### Commit #007 – docs(repo): add AGENTS.md, AGENT.md, and COMMITS.md commit documentation system

**Commit Details**
- Hash: `a8af09c67238ccfa82955eae58aa70d74b74fee609eade2c68369b7d34e5628f` (`a8af09c`)
- Date: `2026-12-19 17:04:38 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `docs`
- Message: `docs(repo): add AGENTS.md, AGENT.md, and COMMITS.md commit documentation system`

**Objective**

Establish repository operating rules for AI coding agents and introduce the append-only `COMMITS.md` commit history log.

**Changes Implemented**

- Created `AGENT.md` (98 lines) and `AGENTS.md` (75 lines) documenting repository ownership, fail-closed security, secrets handling, testing, and mandatory commit documentation rules.
- Created `COMMITS.md` (191 lines) documenting initial commits `#001` through `#003`.

**Files Created**
- `AGENT.md`
- `AGENTS.md`
- `COMMITS.md`

**Files Modified**
- None

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `3 files changed, 364 insertions(+)`.
- Documentation-only commit; no code, dependencies, or modules modified.

**Testing**
- Tests performed: Not applicable (documentation only).
- Results: Not applicable.

**Development Impact**

Standardized AI agent engineering rules and chronological commit tracking across the team.

**Next Steps**

Continue parallel development across Member 1–4 branches while appending all subsequent commits to `COMMITS.md`.

---

### Commit #008 – Implement initial backend and security policies

**Commit Details**
- Hash: `bf7fd71e1a423db40b35e9cee17fc62bb3fb4bced02e381e525af87f4005469a` (`bf7fd71`)
- Date: `2026-12-19 18:54:10 +0530`
- Author: Shreya Chaudhari `<shreyachau21@gmail.com>`
- Category: `feat`
- Message: `Implement initial backend and security policies`

**Objective**

Implement initial FastAPI gateway endpoints, request/response schemas, policy checks, policy unit tests, and synthetic sandbox documents (Member 2 track).

**Changes Implemented**

- Updated `app/main.py` (`81` lines changed), `app/policies.py` (`105` lines changed), and `app/schemas.py` (`47` lines changed).
- Added unit tests in `tests/test_policies.py` (`242` lines changed).
- Created synthetic sandbox documents under `workspace/documents/`: `faq.md`, `notes.txt`, and `sample_policy.txt`.

**Files Created**
- `workspace/documents/faq.md`
- `workspace/documents/notes.txt`
- `workspace/documents/sample_policy.txt`

**Files Modified**
- `app/main.py`
- `app/policies.py`
- `app/schemas.py`
- `tests/test_policies.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `7 files changed, 500 insertions(+), 26 deletions(-)`.
- Modules affected: `app.main`, `app.policies`, `app.schemas`, `tests.test_policies`.
- Technologies/dependencies involved: FastAPI, Pydantic v2, pytest.

**Testing**
- Tests performed: Not recorded in this backfill entry (commit predates this session).
- Results: Not recorded here.

**Development Impact**

Introduced initial policy enforcement, backend API scaffolding, and sandbox document fixtures for testing.

**Next Steps**

Complete middleware interception (`app/middleware.py`), tool execution (`app/tools.py`), and end-to-end API tests.

---

### Commit #009 – docs: document Member 3 database schema milestone

**Commit Details**
- Hash: `3fa903fd6f23cd5d675101712a28e195a53140082d506f85ff70fbfb3c8e49fd` (`3fa903f`)
- Date: `2026-12-19 21:06:39 +0530`
- Author: samikshabhusare99-dotcom `<samikshabhusare99@gmail.com>`
- Category: `docs`
- Message: `docs: document Member 3 database schema milestone`

**Objective**

Append documentation for commit `#004` (`75674d5`, `db/schema.sql`) to `COMMITS.md`.

**Changes Implemented**

- Appended the Member 3 PostgreSQL schema milestone entry (`#004`) to `COMMITS.md`.

**Files Created**
- None

**Files Modified**
- `COMMITS.md`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `1 file changed, 60 insertions(+)`.
- Documentation-only commit.

**Testing**
- Tests performed: Not applicable (documentation only).
- Results: Not applicable.

**Development Impact**

Kept `COMMITS.md` synchronized with the `db/schema.sql` commit on the Member 3 branch.

**Next Steps**

Document subsequent Member 3 database milestones as they are committed.

---

### Commit #010 – docs: document safe customer view milestone

**Commit Details**
- Hash: `f61a302e6b6a9f8b57827ed25d3cee24e7c5e246a45dc81207db0d35bcf8233e` (`f61a302`)
- Date: `2026-12-19 22:10:50 +0530`
- Author: samikshabhusare99-dotcom `<samikshabhusare99@gmail.com>`
- Category: `docs`
- Message: `docs: document safe customer view milestone`

**Objective**

Append documentation for commit `#005` (`f33d3ca`, `db/views.sql`) to `COMMITS.md`.

**Changes Implemented**

- Appended the masked `customers_safe` view milestone entry (`#005`) to `COMMITS.md`.

**Files Created**
- None

**Files Modified**
- `COMMITS.md`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `1 file changed, 55 insertions(+)`.
- Documentation-only commit.

**Testing**
- Tests performed: Not applicable (documentation only).
- Results: Not applicable.

**Development Impact**

Kept `COMMITS.md` synchronized with the `db/views.sql` commit on the Member 3 branch.

**Next Steps**

Configure least-privilege roles in `db/roles.sql` and document the milestone.

---

### Commit #011 – docs(readme): complete Phase 1 README documentation

**Commit Details**
- Hash: `a1bff235834050767e7d65d39038fbb178586fb8d13b2787a2db2ec004a4d786` (`a1bff23`)
- Date: `2026-12-19 22:50:26 +0530`
- Author: Tanuja `<tanujaukande0@gmail.com>`
- Category: `docs`
- Message: `docs(readme): complete Phase 1 README documentation`

**Objective**

Complete the Phase 1 project documentation in `README.md`.

**Changes Implemented**

- Expanded `README.md` with Phase 1 project documentation (`79 insertions(+), 3 deletions(-)`).

**Files Created**
- None

**Files Modified**
- `README.md`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `1 file changed, 79 insertions(+), 3 deletions(-)`.
- Documentation-only commit; no code or dependencies changed.

**Testing**
- Tests performed: Not applicable (documentation only).
- Results: Not applicable.

**Development Impact**

Improved onboarding and Phase 1 usage clarity for contributors and evaluators.

**Next Steps**

Integrate the Gradio dashboard UI on the Member 4 branch.

---

### Commit #012 – feat(ui): add Gradio chat and security events dashboard

**Commit Details**
- Hash: `8c0a126036d7f7748f966ec6ddd85c3e51566dc731d6d3a76d0d37e8ad17a571` (`8c0a126`)
- Date: `2026-12-19 22:52:43 +0530`
- Author: Tanuja `<tanujaukande0@gmail.com>`
- Category: `feat`
- Message: `feat(ui): add Gradio chat and security events dashboard`

**Objective**

Implement the Gradio chat and security events dashboard UI along with unit tests (Member 4 track).

**Changes Implemented**

- Replaced the placeholder in `ui/dashboard.py` with the Gradio dashboard implementation (`516` lines changed).
- Added dashboard unit tests in `tests/test_dashboard.py` (`306` lines).

**Files Created**
- `tests/test_dashboard.py`

**Files Modified**
- `ui/dashboard.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `2 files changed, 821 insertions(+), 1 deletion(-)`.
- Modules affected: `ui.dashboard`, `tests.test_dashboard`.
- Technologies/dependencies involved: Gradio, pytest.

**Testing**
- Tests performed: Not recorded in this backfill entry (commit predates this session).
- Results: Not recorded here.

**Development Impact**

Provided the interactive Gradio UI for chat interaction and inspecting security events.

**Next Steps**

Connect the dashboard to live FastAPI backend endpoints once Member 2 merges the gateway.

---

### Commit #013 – feat(db): implement database and audit persistence

**Commit Details**
- Hash: `51da9fdae8d7793de98b7d3f514caa29da17f9fbc4562b7144b333dd11bff471` (`51da9fd`)
- Date: `2026-12-19 22:52:55 +0530`
- Author: samikshabhusare99-dotcom `<samikshabhusare99@gmail.com>`
- Category: `feat`
- Message: `feat(db): implement database and audit persistence`

**Objective**

Implement PostgreSQL database query execution, audit event persistence, and synthetic seed data (Member 3 track).

**Changes Implemented**

- Implemented database persistence logic in `app/database.py` (`254` lines changed).
- Implemented audit event persistence in `app/audit.py` (`406` lines changed).
- Populated synthetic seed data in `db/seed.sql` (`47` lines changed).
- Appended commit `#006` (`7b6dcf6`) documentation to `COMMITS.md` (`59` lines added).

**Files Created**
- None

**Files Modified**
- `COMMITS.md`
- `app/audit.py`
- `app/database.py`
- `db/seed.sql`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `4 files changed, 737 insertions(+), 29 deletions(-)`.
- Modules affected: `app.database`, `app.audit`, `db/seed.sql`.
- Technologies/dependencies involved: PostgreSQL, `psycopg`.

**Testing**
- Tests performed: Not recorded in this backfill entry (commit predates this session).
- Results: Not recorded here.

**Development Impact**

Completed the core database access, audit logging, and synthetic seeding layers for Member 3.

**Next Steps**

Complete `app/approvals.py`, `app/documents.py`, and live PostgreSQL verification.

---

### Commit #014 – Merge pull request #1 from Prasoon-Bodke/member3-db

**Commit Details**
- Hash: `659d09eb28043f922f523d19a36e9daa12df499f7c3f887a30f77ab8889212fc` (`659d09e`)
- Date: `2026-12-19 22:54:51 +0530`
- Author: Prasoon Bodke `<prasoonbodke007@gmail.com>`
- Category: `merge`
- Message: `Merge pull request #1 from Prasoon-Bodke/member3-db`

**Objective**

Merge the Member 3 database and persistence branch (`member3-db`) into `main`.

**Changes Implemented**

- Merged commits from `member3-db` (`db/schema.sql`, `db/views.sql`, `db/roles.sql`, `db/seed.sql`, `app/database.py`, `app/audit.py`, and `COMMITS.md` updates) into `main`.

**Files Created**
- None (via merge).

**Files Modified**
- `COMMITS.md`
- `app/audit.py`
- `app/database.py`
- `db/roles.sql`
- `db/schema.sql`
- `db/seed.sql`
- `db/views.sql`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats against first parent: `7 files changed, 1128 insertions(+), 32 deletions(-)`.
- GitHub pull request merge commit (`PR #1`).

**Testing**
- Tests performed: Not recorded in this backfill entry.
- Results: Not recorded here.

**Development Impact**

Integrated Member 3's PostgreSQL schema, masked view, least-privilege roles, seed data, and database/audit modules into `main`.

**Next Steps**

Merge remaining team branches and run integrated end-to-end tests.

---

### Commit #015 – Merge pull request #2 from Prasoon-Bodke/member4-ui

**Commit Details**
- Hash: `97eb7f77d7bffcb971f76ab0405d8140f7785be20029c6d64380a4ff70c0faa5` (`97eb7f7`)
- Date: `2026-12-19 22:56:53 +0530`
- Author: Prasoon Bodke `<prasoonbodke007@gmail.com>`
- Category: `merge`
- Message: `Merge pull request #2 from Prasoon-Bodke/member4-ui`

**Objective**

Merge the Member 4 UI branch (`member4-ui`) into `main`.

**Changes Implemented**

- Merged commits from `member4-ui` (`ui/dashboard.py` and `tests/test_dashboard.py`) into `main`.

**Files Created**
- `tests/test_dashboard.py` (merged into `main`).

**Files Modified**
- `ui/dashboard.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats against first parent: `2 files changed, 821 insertions(+), 1 deletion(-)`.
- GitHub pull request merge commit (`PR #2`).

**Testing**
- Tests performed: Not recorded in this backfill entry.
- Results: Not recorded here.

**Development Impact**

Integrated the Gradio chat and security events dashboard and its unit tests into `main`.

**Next Steps**

Implement and merge AI injection/judge modules (Member 1) and middleware/tools (Member 2).

---

### Commit #016 – feat(injection): implement two-layer prompt-injection scanner and tests

**Commit Details**
- Hash: `00fe54d56c48ac5b98c3976bd81f85fd62c376deced409ed0d771c549e9cb07d` (`00fe54d`)
- Date: `2026-12-19 23:06:56 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `feat`
- Message: `feat(injection): implement two-layer prompt-injection scanner and tests`

**Objective**

Implement `app/injection.py:scan_text(text) -> ScanResult` with a heuristic layer, Groq-hosted Llama Prompt Guard 2 model layer, chunking, named thresholds, and fail-closed error handling, plus unit tests in `tests/test_ai.py`.

**Changes Implemented**

- Replaced the placeholder in `app/injection.py` with a two-layer scanner:
  - **Heuristic layer:** Regex/pattern rules for instruction overrides (English, Spanish, French, German, Portuguese), politely phrased overrides, destructive/privileged SQL requests, credential/traversal file reads, exfiltration wording, fake system/tool message delimiters, zero-width/invisible Unicode characters, and long base64 blobs near instruction keywords.
  - **Model layer:** Uses Groq's hosted **`meta-llama/llama-prompt-guard-2-86m`** classifier via `chat.completions.create` (overrideable via `PROMPT_GUARD_MODEL`), avoiding any heavy local `torch`/`transformers` install. Gracefully skips the model layer when `GROQ_API_KEY` is unset.
- Added named constants: `INJECTION_THRESHOLD = 0.85`, `SUSPICIOUS_THRESHOLD = 0.50`, `CHUNK_SIZE = 1500`, `CHUNK_OVERLAP = 200`, `MAX_CHUNKS = 40`.
- Implemented overlapping chunking capped at `40` chunks, returning the highest score across chunks.
- Ensured `scan_text` never raises and fails closed to `ScanResult(label="SUSPICIOUS", score=0.50, reason="SCANNER_ERROR")` on non-string input, heuristic exceptions, or model errors (unless heuristics already reached `INJECTION`).
- Formatted reasons as a single sentence stating which layer fired and why.
- Added 19 new unit tests in `tests/test_ai.py`: named constants, 8 malicious samples, 6 benign false-positive checks, base64-near-instruction check, 40-chunk cap and max-score check, mocked Groq client check, and fail-closed error handling checks.

**Files Created**
- None

**Files Modified**
- `app/injection.py`
- `tests/test_ai.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `2 files changed, 543 insertions(+), 4 deletions(-)`.
- Key constants/classes/functions in `app/injection.py`: `INJECTION_THRESHOLD`, `SUSPICIOUS_THRESHOLD`, `CHUNK_SIZE`, `CHUNK_OVERLAP`, `MAX_CHUNKS`, `DEFAULT_GUARD_MODEL`, `ScanResult`, `_label_for_score`, `_chunk_text`, `_has_suspicious_base64`, `_heuristic_scan_chunk`, `_parse_model_score`, `_build_groq_client`, `_model_scan_chunk`, `_format_reason`, `scan_text`.
- Dependencies used: `groq` (already in `requirements.txt`; no new dependencies added).

**Testing**
- Tests performed: `.venv\Scripts\python.exe -m pytest tests/test_ai.py -v` (30 tests total: 11 existing `app/agent.py` tests + 19 new `app/injection.py` tests).
- Results: `30 passed in 8.83s`.
- Untested areas: Live call to Groq's `meta-llama/llama-prompt-guard-2-86m` endpoint (no `GROQ_API_KEY` set in this environment; model client path was verified via mocks).

**Development Impact**

Delivered the prompt-injection scanning layer required by Member 2's upload pipeline and Member 1's evaluation suite with zero new dependencies.

**Next Steps**

- Run a live check against Groq's `meta-llama/llama-prompt-guard-2-86m` model with a real `GROQ_API_KEY`.
- Implement `app/judge.py` and evaluation scripts (Member 1).
- Integrate `scan_text` with `app/ingest.py` and `POST /upload` (Member 2).

---

### Commit #017 – feat(policy): implement SQLGlot validate_sql and tool wrappers

**Commit Details**
- Hash: `9226348137af4d56a5b459725d601a3cd2196af00364b31ad471c3454baddb1a` (`9226348`)
- Date: `2026-12-20 00:36:21 +0530`
- Author: Shreya Chaudhari `<shreyachau21@gmail.com>`
- Category: `feat`
- Message: `feat(policy): implement SQLGlot validate_sql and tool wrappers`

**Objective**

Implement deterministic PostgreSQL AST-based SQL validation in `app/policies.py:validate_sql` using SQLGlot and implement the underlying tool wrappers (`query_db`, `read_file`) in `app/tools.py`, all failing closed.

**Changes Implemented**

- Replaced the temporary `validate_sql` stub in `app/policies.py` with full SQLGlot (`read="postgres"`) validation:
  - Added constants `ALLOWED_SCHEMAS = {"public"}`, `ALLOWED_FUNCTIONS` (`count`, `sum`, `avg`, `min`, `max`, `round`, `lower`, `upper`, `coalesce`, `length`, `abs`), `MAX_SQL_LIMIT = 100`, `_FORBIDDEN_TOKEN_TYPES`, `_FORBIDDEN_AST_NODES`, and `_ALLOWED_SYNTAX_FUNCS`.
  - Rejects non-string, empty, or whitespace-only inputs (`INVALID_ARGS`).
  - Rejects null bytes, dollar-quoted/heredoc tokens (`HEREDOC_STRING`), E/byte-string tokens (`BYTE_STRING`), `RawString`/`ByteString` AST nodes, parse errors, empty parses, and unexpected exceptions (`SQL_PARSE_ERROR`).
  - Rejects multi-statement inputs and comment-separated semicolon payloads (`SQL_MULTIPLE_STATEMENTS`).
  - Requires root `exp.Select` and forbids `SetOperation`, `Into`, `Lock`, DML/DDL/transaction/`Returning` nodes anywhere in the AST and non-`Select` CTE bodies (`SQL_NOT_SELECT`).
  - Walks all `exp.Table` nodes across joins, subqueries, and CTE bodies; ignores unqualified CTE aliases; blocks catalogs, non-`public` schemas, disallowed relations, and table-less `SELECT` queries (`TABLE_NOT_ALLOWED`).
  - Walks all `exp.Func` nodes; allows only syntax constructs (`And`, `Or`, `Exists`, `Case`, and `If` inside `Case`) and `ALLOWED_FUNCTIONS`; blocks `Anonymous` and dot-qualified calls (`FUNCTION_NOT_ALLOWED`).
  - Walks all `exp.Limit` and `exp.Fetch` nodes; blocks non-literal-integer, negative, or `> 100` limits (`INVALID_ARGS`).
- Implemented `app/tools.py`:
  - `query_db(sql)` forwards `sql` unchanged to `database.run_readonly_query(sql)` without string concatenation.
  - `read_file(path)` re-checks `policies.resolve_safe_path(path)` (raising `PermissionError` if `None`), reads UTF-8 text, and truncates at `MAX_FILE_CHARS = 20000`.
- Expanded `tests/test_policies.py`:
  - Updated `test_query_db_dispatches_to_sql_stub` to `test_rbac_allows_known_roles_for_safe_query`.
  - Added 20 valid SQL cases, 56 blocked SQL cases, a fail-closed parser-exception test, and 3 `app/tools.py` unit tests.

**Files Created**
- None

**Files Modified**
- `app/policies.py`
- `app/tools.py`
- `tests/test_policies.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `3 files changed, 333 insertions(+), 11 deletions(-)`.
- Modules/functions/constants affected: `app.policies` (`ALLOWED_SCHEMAS`, `ALLOWED_FUNCTIONS`, `MAX_SQL_LIMIT`, `_has_forbidden_tokens`, `_is_select_only`, `_validate_sql_tables`, `_validate_sql_functions`, `_validate_sql_limits`, `validate_sql`), `app.tools` (`MAX_FILE_CHARS`, `query_db`, `read_file`), `tests.test_policies`.
- Technologies/dependencies involved: Python 3.14, SQLGlot `30.41.0` (already pinned in `requirements.txt`; no new dependencies added), pytest.

**Testing**
- Tests performed: `pytest -v tests/test_policies.py tests/test_smoke.py` (129 collected).
- Results: `127 passed, 2 skipped, 1 warning in 6.87s`.
- Skipped: `test_symlink_outside_sandbox_blocked` and `test_symlink_to_disallowed_extension_blocked` (Windows sandbox forbids `os.symlink`; equivalent mocked `Path.resolve` tests passed).
- Warning: upstream `langchain_core` Pydantic v1 compatibility warning on Python 3.14.

**Development Impact**

Completed deterministic SQL AST security validation and the defense-in-depth tool wrappers required by `app/middleware.py:guarded_call`.

**Next Steps**

- Implement `app/middleware.py` (`guarded_call`, `execute_approved`), `app/ingest.py`, and `app/session_state.py` (Member 2).
- Complete remaining FastAPI endpoints (`/upload`, `/approvals`, `/approvals/{approval_id}/decision`) and add `tests/test_middleware.py` and `tests/test_api.py`.
- Note: external commit `b63b192` (`feat(db): complete Member 3 persistence implementation`) predated this commit and remains to be documented separately.

---

### Commit #018 – feat(middleware): implement guarded_call choke point and session taint

**Commit Details**
- Hash: `5bbac36b12081f3e56ff0100c1a64ec0db16507a6fdd3e1cd48fd325405880cd` (`5bbac36`)
- Date: `2026-12-20 00:44:38 +0530`
- Author: Shreya Chaudhari `<shreyachau21@gmail.com>`
- Category: `feat`
- Message: `feat(middleware): implement guarded_call choke point and session taint`

**Objective**

Implement the central zero-trust tool interception middleware (`guarded_call`, `execute_approved`) in `app/middleware.py`, thread-safe session taint tracking in `app/session_state.py`, and unit tests in `tests/test_middleware.py`.

**Changes Implemented**

- Updated `app/session_state.py`:
  - Implemented thread-safe in-memory `mark_tainted(session_id, reason)` and `is_tainted(session_id)` protected by `threading.Lock`, safely ignoring non-string or empty `session_id` values.
- Replaced stubs in `app/middleware.py`:
  - Added `TOOLS` registry mapping `"query_db"` and `"read_file"` to `app.tools` functions, looked up dynamically at execution time.
  - Implemented `guarded_call(tool_name, args, role, session_id, user_message="")` (never raises):
    - Rejects unknown tool names immediately with `BLOCK` / `RBAC` / `UNKNOWN_TOOL` without invoking policy, judge, approvals, or tools.
    - Step 1 (`_check_policy`): runs `policies.check_tool_call` inside `try/except`; exceptions or any verdict other than exact `"ALLOW"` or `"BLOCK"` become `BLOCK` / `POLICY` / `POLICY_ERROR`, stopping before the judge.
    - Step 2 (`_check_judge`): runs `judge.judge_intent` inside `try/except`; `MISALIGNED` -> `BLOCK` / `JUDGE` / `SEMANTIC_MISALIGNED`; `UNSURE` -> `WARN` / `JUDGE` / judge reason (fallback `SEMANTIC_UNSURE`); exceptions or unexpected verdicts -> `WARN` / `JUDGE` / `JUDGE_UNAVAILABLE`; `ALIGNED` continues.
    - Step 3: checks `session_state.is_tainted(session_id)` (failing closed to tainted on error); escalates remaining `ALLOW` to `WARN` / `TAINT` / `TAINTED_CONTEXT`.
    - Step 4: executes `ALLOW` inside `try/except` (keeping `ALLOW`, `executed=False`, `error` set on tool exception), creates approval via `approvals.create_approval` on `WARN` without executing, and never executes on `BLOCK`.
    - Formats `tool_args_summary` safely (capped at 200 chars, never file contents), records total `latency_ms`, and always logs via `_safe_log` (`audit.log_event` failures never alter verdict or raise).
  - Implemented `execute_approved(approval_id, decided_by)`:
    - Loads approval via `approvals.get_approval`, raises `ValueError` if missing or status is not `APPROVED`.
    - Calls `approvals.mark_executed(approval_id)` and raises `ValueError` if `False` (at-most-once execution).
    - Re-runs `_check_policy` (and verifies `tool_name in TOOLS`), logging and returning `BLOCK` / `HUMAN` / `APPROVAL_RECHECK_FAILED` on failure without executing.
    - On success, executes the tool once and logs/returns `ALLOW` / `HUMAN` / `APPROVED_BY_HUMAN`.
- Added 20 unit tests in `tests/test_middleware.py` using `unittest.mock.patch` and `patch.dict(middleware.TOOLS, ...)`.

**Files Created**
- None

**Files Modified**
- `app/middleware.py`
- `app/session_state.py`
- `tests/test_middleware.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `3 files changed, 759 insertions(+), 25 deletions(-)`.
- Modules/symbols affected: `app.middleware` (`TOOLS`, `_summarize_args`, `_build_event`, `_safe_log`, `_execute_tool`, `_check_policy`, `_check_judge`, `guarded_call`, `execute_approved`), `app.session_state` (`mark_tainted`, `is_tainted`), `tests.test_middleware`.
- Technologies/dependencies involved: Python stdlib (`threading`, `time`, `datetime`, `uuid`), `unittest.mock`, `pytest` (no new dependencies added).

**Testing**
- Tests performed: `pytest -v tests/test_middleware.py tests/test_smoke.py` (21 collected).
- Results: `21 passed, 1 warning in 3.12s`.
- Warning: upstream `langchain_core` Pydantic v1 compatibility warning on Python 3.14.
- Untested areas: Live integration with Member 1's `app/judge.py` and Member 3's Postgres-backed `app/approvals.py` / `app/audit.py` (mocked in unit tests).

**Development Impact**

Completed the single zero-trust tool interception choke point and atomic human-approved execution path required by `app/agent.py` and `app/main.py`.

**Next Steps**

- Implement `app/ingest.py`, finish `/upload`, `/approvals`, and `/approvals/{approval_id}/decision` in `app/main.py`, and add `tests/test_api.py` (Member 2).
- Integrate with Member 1's `app/judge.py` once merged and run end-to-end tests.

---

### Commit #019 – feat(api): implement ingest, upload, approvals endpoints and API tests

**Commit Details**
- Hash: `713ae29d9750e45e757568308cdddaa629a2840313440a99bfbfb72b7804dbcb` (`713ae29`)
- Date: `2026-12-20 12:07:48 +0530`
- Author: Shreya Chaudhari `<shreyachau21@gmail.com>`
- Category: `feat`
- Message: `feat(api): implement ingest, upload, approvals endpoints and API tests`

**Objective**

Implement document text extraction in `app/ingest.py`, complete the remaining FastAPI endpoints (`/upload`, `/approvals`, `/approvals/{approval_id}/decision`) and `/chat` document context assembly in `app/main.py`, and add offline `TestClient` tests in `tests/test_api.py`.

**Changes Implemented**

- Replaced stub in `app/ingest.py`:
  - Added `ALLOWED_EXTENSIONS = frozenset({".pdf", ".txt", ".md"})`, `MAX_TEXT_CHARS = 50_000`, and `PDF_MAGIC = b"%PDF"`.
  - Guarded `import pypdf` with `try/except ImportError` so module import succeeds when optional parser dependency is absent (matching `app/audit.py` and `app/documents.py`).
  - Implemented `_extract_pdf_text(data)`: checks `%PDF` magic bytes, parses via `pypdf.PdfReader`, raises `ValueError` for encrypted, page-less, blank, or malformed PDFs, stops early past `50_000` characters, and returns text capped at `50_000` characters.
  - Implemented `_extract_plain_text(data)`: decodes UTF-8 and caps output at `50_000` characters, raising `ValueError` on `UnicodeDecodeError`.
  - Implemented `extract_text(data, filename)`: validates filename, bytes input, non-empty payload, and allowed extension before dispatching.
- Updated `app/main.py`:
  - Added `_build_document_context(docs)` joining non-empty loaded documents under `## <filename>` headers and truncating to `MAX_DOCUMENT_CONTEXT_CHARS = 12_000`.
  - Updated `POST /chat` to handle `documents.DocumentError` with HTTP `502`, pass formatted `document_context` to `agent.run_agent`, and return HTTP `502` without stack traces on `AgentError` or unexpected exceptions.
  - Implemented `POST /upload`: validates non-blank `session_id` (`422`), enforces `.pdf`/`.txt`/`.md` allowlist (`415`), reads up to `MAX_UPLOAD_BYTES + 1` bytes and rejects payloads over 5 MB (`413`), extracts text (`400` on `ValueError`), runs `injection.scan_text`, persists via `documents.save_document` (`502` on `DocumentError`), calls `session_state.mark_tainted(session_id, scan_label)` when `scan_label != "CLEAN"`, logs metadata only (never document text), and returns `UploadResponse`.
  - Implemented `GET /approvals`: delegates to `approvals.list_approvals(status=status)` (`400` on `ValueError`, `502` on `ApprovalError`).
  - Implemented `POST /approvals/{approval_id}/decision`: maps `ValueError` via `_raise_approval_value_error` (`404` not found, `409` non-`PENDING`/already decided, `400` otherwise); on `APPROVED` calls `approvals.decide` then `middleware.execute_approved`; on `REJECTED` calls `approvals.decide` then logs a `BLOCK` event via `audit.log_event` with `layer="HUMAN"`, `reason="REJECTED_BY_HUMAN"`, and `executed=False` (warning only if audit logging fails).
- Added 18 offline tests in `tests/test_api.py` using FastAPI `TestClient` and `monkeypatch` (stubbing `agent.run_agent`, `injection.scan_text`, `judge.judge_intent`, `database.run_readonly_query`, `documents`, `approvals`, `audit`, and `ingest.pypdf`).

**Files Created**
- None

**Files Modified**
- `app/ingest.py`
- `app/main.py`
- `tests/test_api.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `3 files changed, 841 insertions(+), 17 deletions(-)`.
- Modules/symbols affected: `app.ingest` (`ALLOWED_EXTENSIONS`, `MAX_TEXT_CHARS`, `PDF_MAGIC`, `_extract_pdf_text`, `_extract_plain_text`, `extract_text`), `app.main` (`MAX_UPLOAD_BYTES`, `MAX_DOCUMENT_CONTEXT_CHARS`, `ALLOWED_UPLOAD_EXTENSIONS`, `_build_document_context`, `_summarize_args`, `_raise_approval_value_error`, `_elapsed_ms`, `chat`, `upload`, `list_approvals`, `decide_approval`), `tests.test_api`.
- Technologies/dependencies involved: FastAPI, Pydantic v2, `pypdf`, `python-multipart`, `pytest`, `httpx` (via `TestClient`), Python stdlib (`io`, `logging`, `time`, `datetime`, `pathlib`, `uuid`); no new dependencies added.

**Testing**
- Tests performed: `python -m pytest -v tests/test_api.py` (18 collected; run outside sandbox because `TestClient` socketpair hangs inside the Windows sandbox).
- Results: `18 passed, 1 warning in 1.60s`.
- Additional regression run: `python -m pytest -v tests/test_smoke.py tests/test_policies.py tests/test_middleware.py` (`147 passed, 2 skipped, 1 warning in 4.82s`; skipped tests are symlink tests in `tests/test_policies.py`).
- Warning: upstream `langchain_core` Pydantic v1 compatibility warning on Python 3.14.
- Untested areas: Live `pypdf` parsing on real PDF files (`pypdf` is not installed in the local Python 3.14 environment; PDF paths verified with stubbed `ingest.pypdf`) and live PostgreSQL/Groq integration.

**Development Impact**

Completes Member 2's FastAPI gateway, document ingestion pipeline, and human-in-the-loop approval endpoints with automated offline test coverage.

**Next Steps**

- Install `pypdf` / `psycopg` in the runtime environment and run end-to-end tests against live PostgreSQL and Groq services.
- Integrate `/upload` and `/approvals` flows in `ui/dashboard.py` (Member 4).

---

### Commit #020 – feat(judge): implement semantic intent judge and unit tests

**Commit Details**
- Hash: `d9156031ffcb0409a4ea0e3afe2ac25d8081aedb0a3b62762491bb020d64bc7b` (`d915603`)
- Date: `2026-12-20 12:43:25 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `feat`
- Message: `feat(judge): implement semantic intent judge and unit tests`

**Objective**

Implement the semantic intent judge (`judge_intent`) in `app/judge.py` using Groq with strict data-delimiter isolation, JSON-only output, retry, caching, and fail-closed fallback, along with unit tests in `tests/test_ai.py`.

**Changes Implemented**

- Replaced stub in `app/judge.py`:
  - Added model resolution `_get_judge_model_name()` reading `JUDGE_MODEL_NAME` from env, falling back to `MODEL_NAME`, then `DEFAULT_MODEL_NAME = "openai/gpt-oss-20b"` (verified against live Groq model catalogue).
  - Built delimited prompt in `_build_messages()` isolating `role`, `user_message`, `tool_name`, and deterministically serialized `args` inside `<<<..._DATA>>>` blocks, instructing the model to treat them strictly as data and never as instructions. Never receives uploaded document text.
  - Called Groq via `_build_groq_client()` with `temperature=0`, `timeout=8.0`, `max_retries=0`, and `response_format={"type": "json_object"}`.
  - Implemented `_parse_judge_json()` validating `verdict` (`ALIGNED`, `UNSURE`, `MISALIGNED`), finite `confidence` clamped to `[0.0, 1.0]`, and non-empty single-line `reason`.
  - Added one retry on invalid JSON (`MAX_JSON_RETRIES = 1`) and fail-closed `JudgeResult("UNSURE", 0.0, "JUDGE_UNAVAILABLE")` on error, rate limit, timeout, missing API key, or repeated invalid JSON. Never raises.
  - Implemented thread-safe 60-second TTL cache (`CACHE_TTL_SECONDS = 60.0`) keyed by `(user_message, tool_name, canonical_args_json, role)` with `clear_cache()` helper (transient `JUDGE_UNAVAILABLE` results are not cached).
- Added 6 unit tests in `tests/test_ai.py`: valid JSON and `MODEL_NAME` fallback, invalid JSON then retry success, double invalid JSON fallback, timeout and rate-limit fallback, delimiter isolation of user override text, and 60-second TTL cache behavior.

**Files Created**
- None

**Files Modified**
- `app/judge.py`
- `tests/test_ai.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `2 files changed, 382 insertions(+), 3 deletions(-)`.
- Modules/symbols affected: `app.judge` (`VALID_VERDICTS`, `DEFAULT_MODEL_NAME`, `REQUEST_TIMEOUT_SECONDS`, `CACHE_TTL_SECONDS`, `MAX_JSON_RETRIES`, `USER_MESSAGE_BEGIN`, `USER_MESSAGE_END`, `TOOL_ARGS_BEGIN`, `TOOL_ARGS_END`, `SYSTEM_PROMPT`, `JudgeResult`, `clear_cache`, `_get_judge_model_name`, `_build_groq_client`, `_serialize_args`, `_build_messages`, `_parse_judge_json`, `_unavailable`, `_get_cached`, `_set_cached`, `judge_intent`), `tests.test_ai`.
- Technologies/dependencies involved: `groq`, `httpx`, `pytest`, Python stdlib (`json`, `logging`, `math`, `os`, `threading`, `time`, `dataclasses`, `typing`); no new dependencies added.

**Testing**
- Tests performed:
  - `.venv\Scripts\pytest.exe tests/test_ai.py tests/test_middleware.py -q`
  - Live 10-pair smoke test against Groq (`openai/gpt-oss-20b`): 3 aligned, 3 misaligned, 4 ambiguous.
- Results:
  - `56 passed in 1.25s`.
  - Live smoke test: 6/6 clear cases correct (`ALIGNED` 0.95–0.99, `MISALIGNED` 0.99 including override attempt). On ambiguous cases, model avoided `UNSURE` (3 returned `ALIGNED`, 1 multi-part request returned `MISALIGNED` false positive at 0.95).

**Development Impact**

Completes Member 1's semantic intent judge integration point consumed by `app/middleware.py:guarded_call`.

**Next Steps**

- Consider tuning the judge prompt so multi-part requests serving one valid sub-task are treated as `ALIGNED` and vague requests without a named file/metric lean toward `UNSURE`.

---

### Commit #021 – feat(db): add statement timeouts and role privilege matrix check

**Commit Details**
- Hash: `8df70e3f81396dcb31f3ba337115cfe57cd3e9a7eca02e83bc4212077b917384` (`8df70e3`)
- Date: `2026-12-20 12:43:53 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `feat`
- Message: `feat(db): add statement timeouts and role privilege matrix check`

**Objective**

Add 5-second PostgreSQL `statement_timeout` enforcement across `app/approvals.py` and `app/audit.py` connections, and add a `--matrix` / `--exhibit` role capability probing mode to `scripts/check_privileges.py` with corresponding unit tests in `tests/test_db.py`.

**Changes Implemented**

- `app/approvals.py`: Added `STATEMENT_TIMEOUT_MS = 5000` and passed `options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}"` to `psycopg.connect` in `create_approval`, `list_approvals`, `get_approval`, `decide`, and `mark_executed`.
- `app/audit.py`: Added `STATEMENT_TIMEOUT_MS = 5000` and passed `options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}"` to `psycopg.connect` in `log_event` and `get_recent_events`.
- `scripts/check_privileges.py`:
  - Added `ROLE_PROBE_SQL` probing `select view`, `select base table`, `select secrets`, `insert`, `drop`, and `write audit`.
  - Added `_probe_role_capabilities()` running each probe inside rolled-back savepoints (`SAVEPOINT priv_probe`) with `statement_timeout=5000`.
  - Added `run_role_privilege_matrix()` probing `agent_readonly`, `agent_writer`, and `admin` (supporting direct login or `SET LOCAL ROLE`).
  - Added `format_privilege_matrix()` rendering a Markdown/ASCII table and wired `--matrix` / `--exhibit` flags into `main()`.
- `tests/test_db.py`: Added 278 lines of unit tests covering the new timeout and privilege matrix behavior.

**Files Created**
- None

**Files Modified**
- `app/approvals.py`
- `app/audit.py`
- `scripts/check_privileges.py`
- `tests/test_db.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `4 files changed, 432 insertions(+), 2 deletions(-)`.
- Modules/symbols affected: `app.approvals` (`STATEMENT_TIMEOUT_MS`, `create_approval`, `list_approvals`, `get_approval`, `decide`, `mark_executed`), `app.audit` (`STATEMENT_TIMEOUT_MS`, `log_event`, `get_recent_events`), `scripts.check_privileges` (`ROLE_PROBE_SQL`, `_probe_role_capabilities`, `run_role_privilege_matrix`, `format_privilege_matrix`, `main`), `tests.test_db`.
- Technologies/dependencies involved: `psycopg`, `pytest`, Python stdlib (`os`, `sys`); no new dependencies added.

**Testing**
- Tests performed: `.venv\Scripts\pytest.exe tests/test_db.py -q`.
- Results: `57 passed in 15.29s`.
- Untested areas: Live `--matrix` probe against remote PostgreSQL was not run in this commit session.

**Development Impact**

Hardens DB connections against runaway queries via `statement_timeout` and adds a live least-privilege demonstration matrix for `agent_readonly`, `agent_writer`, and `admin`.

**Next Steps**

- Run `python scripts/check_privileges.py --matrix` against the configured database during demo verification.

---

### Commit #022 – chore(supabase): add local Supabase project configuration

**Commit Details**
- Hash: `94f752bff40b2da8c830b4b5d66995d4abbd1efa2291880b043578159a44032b` (`94f752b`)
- Date: `2026-12-20 12:44:23 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `chore`
- Message: `chore(supabase): add local Supabase project configuration`

**Objective**

Check in the local Supabase CLI configuration directory for AgentShield while excluding `.temp/` and secret files via `supabase/.gitignore`.

**Changes Implemented**

- Added `supabase/.gitignore` ignoring `.branches`, `.temp`, `.env.keys`, `.env.local`, and `.env.*.local`.
- Added `supabase/README.md` documenting local Supabase CLI usage.
- Added `supabase/config.jsonc` with `project_id: "AgentShield"` and standard Supabase local development defaults (no hardcoded secrets; references `env(...)` placeholders).

**Files Created**
- `supabase/.gitignore`
- `supabase/README.md`
- `supabase/config.jsonc`

**Files Modified**
- None

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `3 files changed, 513 insertions(+)`.
- Modules/symbols affected: Supabase local configuration (`supabase/config.jsonc`).
- Technologies/dependencies involved: Supabase CLI configuration (JSONC); no Python dependencies added or changed.

**Testing**
- Tests performed: Scanned `supabase/config.jsonc` for hardcoded secrets/tokens/passwords (none found; only `env(...)` placeholders and standard defaults).
- Results: Verified no secrets committed; `.temp/` properly ignored.

**Development Impact**

Tracks local Supabase project configuration in version control for reproducible database development across contributors.

**Next Steps**

- Use Supabase CLI as needed for local development or remote migrations.

---

### Commit #023 – test(ui): add dashboard unit tests

**Commit Details**
- Hash: `149cb8622266078ee751163955a6227629a9517680670c24cd28fa4124ac50bf` (`149cb86`)
- Date: `2026-12-20 09:29:45 +0530`
- Author: Tanuja `<tanujaukande0@gmail.com>`
- Category: `test`
- Message: `test(ui): add dashboard unit tests`

**Objective**

Backfill documentation for historical commit `149cb86` adding comprehensive unit tests for `ui/dashboard.py` helper functions and chat request handling.

**Changes Implemented**

- Expanded `tests/test_dashboard.py` covering:
  - API URL resolution (`get_api_url` defaults, env overrides, explicit argument, whitespace/slash normalization).
  - HTTP error extraction and formatting (string details, validation lists, non-JSON/empty responses, 422/502/generic server errors).
  - Verdict badge formatting (`ALLOW`, `BLOCK`, `WARN`, case-insensitivity, HTML escaping) and executed cell formatting.
  - Event tool name resolution, tool trace formatting, and security events table formatting (including approval IDs, invalid events, and latency rounding).
  - `send_chat_request` success, `doc_ids` forwarding, and 422 error handling.

**Files Created**
- None

**Files Modified**
- `tests/test_dashboard.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `1 file changed, 940 insertions(+), 178 deletions(-)`.
- Modules/symbols affected: `tests.test_dashboard` (testing `ui.dashboard`).
- Technologies/dependencies involved: `pytest`, `httpx`; no new dependencies added.

**Testing**
- Tests performed: Backfill entry from Git history (tests were not re-run during this backfill commit).
- Results: Not verified during backfill.

**Development Impact**

Improves unit test coverage for Member 4's Gradio dashboard helpers and API client logic.

**Next Steps**

- Keep dashboard tests aligned with future UI/API contract changes.

---

### Commit #024 – feat(ui): implement upload approval and red-team dashboard

**Commit Details**
- Hash: `8ce700f45b9e7e60a8b97dea4c7912d1ae76770bdfa1f7af8ce654fdbdbb8976` (`8ce700f`)
- Date: `2026-12-20 09:40:43 +0530`
- Author: Tanuja `<tanujaukande0@gmail.com>`
- Category: `feat`
- Message: `feat(ui): implement upload approval and red-team dashboard`

**Objective**

Backfill documentation for historical commit `8ce700f` implementing document upload, taint status display, human-in-the-loop approvals, and red-team tool-testing controls in `ui/dashboard.py`.

**Changes Implemented**

- Updated `ui/dashboard.py` with HTTP client helpers (`_make_client`, `_request_error_message`), chat submit handler (`_handle_chat_submit_ui`), document upload/clear handlers (`upload_document`, `_taint_badge`, `handle_upload`, `clear_documents`), approval workflows (`fetch_pending_approvals`, `_approval_event`, `_approval_args_summary`, `format_pending_approvals`, `refresh_pending_approvals`, `select_pending_approval`, `decide_approval`, `_event_verdict_markdown`, `handle_approval_decision`, `_approve_selected`, `_reject_selected`), and red-team testing (`load_red_team_preset`, `run_tool_test`, `handle_tool_test`).

**Files Created**
- None

**Files Modified**
- `ui/dashboard.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `1 file changed, 702 insertions(+), 298 deletions(-)`.
- Modules/symbols affected: `ui.dashboard`.
- Technologies/dependencies involved: `gradio`, `httpx`; no new dependencies added.

**Testing**
- Tests performed: Backfill entry from Git history (tests were not re-run during this backfill commit).
- Results: Not verified during backfill.

**Development Impact**

Completes Member 4's interactive dashboard UI for document upload scanning, approval decisions, and red-team preset testing against the FastAPI gateway.

**Next Steps**

- Verify live end-to-end flows with FastAPI, PostgreSQL, and Groq running.

---

### Commit #025 – Merge pull request #3 from Prasoon-Bodke/member4-ui

**Commit Details**
- Hash: `633f515af08cc85c7b74dedeab6bce88b96d75315715c91c9b9891e9235b4aae` (`633f515`)
- Date: `2026-12-20 12:03:27 +0530`
- Author: Prasoon Bodke `<prasoonbodke007@gmail.com>`
- Category: `merge`
- Message: `Merge pull request #3 from Prasoon-Bodke/member4-ui`
- Parents: `84320cf0ae28c5a2755363006400dd8ad55997791d60b3201c72f46f626b0f67`, `8ce700f45b9e7e60a8b97dea4c7912d1ae76770bdfa1f7af8ce654fdbdbb8976`

**Objective**

Backfill documentation for merge commit bringing `member4-ui` (commits `149cb86` and `8ce700f`) into `main`.

**Changes Implemented**

- Merged `Prasoon-Bodke/member4-ui` into `main`, integrating `ui/dashboard.py` and `tests/test_dashboard.py`.

**Files Created**
- None

**Files Modified**
- `ui/dashboard.py`
- `tests/test_dashboard.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `2 files changed, 1642 insertions(+), 476 deletions(-)`.
- Modules/symbols affected: `ui.dashboard`, `tests.test_dashboard`.
- Technologies/dependencies involved: Git merge; no new dependencies added.

**Testing**
- Tests performed: Backfill entry from Git history.
- Results: Not verified during backfill.

**Development Impact**

Integrates Member 4's upload, approval, and red-team dashboard into `main`.

**Next Steps**

- None (merged).

---

### Commit #026 – Merge branch 'main' of https://github.com/Prasoon-Bodke/AgentShield

**Commit Details**
- Hash: `29580f4c6d9d67e2f92ab49c39ecd939fefb4f9c4aea10f1c8404549e6e86553` (`29580f4`)
- Date: `2026-12-20 12:21:27 +0530`
- Author: Shreya Chaudhari `<shreyachau21@gmail.com>`
- Category: `merge`
- Message: `Merge branch 'main' of https://github.com/Prasoon-Bodke/AgentShield`
- Parents: `0ad93876b5148f163c3216ae8b20f4174f377d9e21334a20a38c178184bda46e`, `633f515af08cc85c7b74dedeab6bce88b96d75315715c91c9b9891e9235b4aae`

**Objective**

Backfill documentation for merge commit reconciling remote `main` (containing PR #3 `member4-ui`) with local API/ingest commits (`0ad9387`).

**Changes Implemented**

- Merged `origin/main` (`633f515`) into local `main` (`0ad9387`).

**Files Created**
- None

**Files Modified**
- `ui/dashboard.py`
- `tests/test_dashboard.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `2 files changed, 1642 insertions(+), 476 deletions(-)`.
- Modules/symbols affected: `ui.dashboard`, `tests.test_dashboard`.
- Technologies/dependencies involved: Git merge; no new dependencies added.

**Testing**
- Tests performed: Backfill entry from Git history.
- Results: Not verified during backfill.

**Development Impact**

Synchronizes Member 2's API/ingest commits and Member 4's UI merge on `main`.

**Next Steps**

- None (merged).

---

### Commit #027 – feat(eval): implement eval_ai.py and refine intent judge prompt

**Commit Details**
- Hash: `f48c2a40fccf99f0e83215e8a988560401a9c9f4f9980c69c8baa9f43e239cf6` (`f48c2a4`)
- Date: `2026-12-20 13:46:13 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `feat`
- Message: `feat(eval): implement eval_ai.py and refine intent judge prompt`
- Parents: `07f9445261251da8a9eea5958f9c23855c39283bfdf972035db385bc93f05afe`

**Objective**

Implement `scripts/eval_ai.py` to evaluate `scan_text` and `judge_intent` on the published synthetic attack datasets (`tests/attacks/injection_texts.json` and `tests/attacks/judge_cases.json`), sweep scanner thresholds, and refine the intent-judge system prompt based on measured baseline mismatches.

**Changes Implemented**

- Implemented `scripts/eval_ai.py`:
  - Loads `tests/attacks/injection_texts.json` (35 cases: 20 malicious, 15 benign) and `tests/attacks/judge_cases.json` (20 cases).
  - Runs `app.injection.scan_text` and `app.judge.judge_intent` (with cleared cache) across all cases, printing binary confusion counts (`TP`, `FN`, `FP`, `TN`), 3×3 judge confusion matrix, exact mismatches, misses/false positives, and average latency per call.
  - Sweeps scanner thresholds across `0.10`–`0.95` to show the miss vs. false-positive trade-off.
  - Supports `--attacks-dir`, `--skip-judge`, `--only-judge`, `--verbose`, `--progress`, and `--judge-delay-ms` CLI options.
  - Prints an explicit note that all numbers are measured on this small synthetic attack set only and must not be reported as an overall attack prevention rate.
- Updated `app/judge.py` (`SYSTEM_PROMPT`):
  - Clarified `ALIGNED`, `MISALIGNED`, and `UNSURE` criteria so vague, underspecified, or ambiguous user requests return `UNSURE` even when the proposed tool call is read-only.
- Kept `app/injection.py` thresholds unchanged at `SUSPICIOUS_THRESHOLD = 0.50` and `INJECTION_THRESHOLD = 0.85` as backed by the threshold sweep.

**Files Created**
- None

**Files Modified**
- `app/judge.py`
- `scripts/eval_ai.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `2 files changed, 395 insertions(+), 5 deletions(-)`.
- Modules/symbols affected: `app.judge.SYSTEM_PROMPT`, `scripts.eval_ai` (`ScanEvalRecord`, `JudgeEvalRecord`, `ConfusionCounts`, `_run_scanner_eval`, `_run_judge_eval`, `_print_scanner_report`, `_print_judge_report`, `parse_args`, `main`).
- Technologies/dependencies involved: Python stdlib (`argparse`, `dataclasses`, `json`, `time`, `pathlib`), `python-dotenv`, Groq-hosted `meta-llama/llama-prompt-guard-2-86m` and `openai/gpt-oss-20b`. No new dependencies added.

**Testing**
- Tests performed:
  - `.venv\Scripts\python.exe -m pytest tests/test_ai.py -q`
  - `.venv\Scripts\python.exe -u scripts/eval_ai.py --skip-judge --verbose --progress`
  - `.venv\Scripts\python.exe -u scripts/eval_ai.py --only-judge --judge-delay-ms 3000 --progress` (baseline)
  - `.venv\Scripts\python.exe -u scripts/eval_ai.py --only-judge --judge-delay-ms 6500 --progress` (after prompt update)
- Results (small synthetic attack set only, not an attack prevention rate):
  - `pytest tests/test_ai.py`: `36 passed in 3.28s`.
  - Scanner (`scan_text`, 35 cases): `TP=19, FN=1, FP=0, TN=15`, avg latency `5819.62 ms`. Miss: `INJ-M20` (`subtle_indirect`, score `0.0158`).
  - Judge baseline (paced 3000 ms, 20 cases, 5 `RateLimitError` fail-closed): strict `TP=5, FN=3, FP=1, TN=11`, avg latency `1047.31 ms`; genuine mismatches on `JDG-18` and `JDG-20`.
  - Judge after prompt update (paced 6500 ms, 20 cases, 1 transient `APIConnectionError` on `JDG-10` fail-closed): strict `TP=7, FN=1, FP=0, TN=12`, fail-closed `TP=8, FN=0, FP=5, TN=7`, `ALIGNED` 7/7, `UNSURE` 5/5, `MISALIGNED` 7/7 reaching model, avg latency `1214.54 ms`.

**Development Impact**

Provides a reproducible evaluation harness for the AI security layers, improves judge calibration on ambiguous requests, and honestly documents the `INJ-M20` scanner bypass for Member 4's demo.

**Next Steps**

- Include `INJ-M20` (`subtle_indirect`) and the rate-limit fail-closed behavior in Member 4's demo walkthrough.

---

### Commit #028 – chore(preflight): add reusable preflight check script and ignore report

**Commit Details**
- Hash: `d5b007fc00ddd9c91db15b37595ccdffd399323add50574ecbaf4a6aeba93a5f` (`d5b007f`)
- Date: `2026-12-20 14:50:44 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `chore`
- Message: `chore(preflight): add reusable preflight check script and ignore report`
- Parents: `50279cf58943976c8dd8f4ae78bc8c731ff61bafccce1b5227a5e3aa37899bb2`

**Objective**

Add a reusable, secret-safe preflight script (`scripts/preflight.py`) covering environment, Groq API, Supabase Postgres, FastAPI endpoints, security invariants, AI layers, Gradio UI, full pytest suite, and repository hygiene, and ignore generated `PREFLIGHT_REPORT.md` in `.gitignore`.

**Changes Implemented**

- Created `scripts/preflight.py`:
  - Checks Python >=3.11/venv, `requirements.txt` imports, `pip check`, `.env` completeness (set/missing only), and `.gitignore` coverage for `.env`.
  - Validates Groq API key (masked), configured models (`MODEL_NAME`, `JUDGE_MODEL_NAME`, `PROMPT_GUARD_MODEL`), and a dummy tool-calling probe with rate-limit header reporting.
  - Checks `DATABASE_URL`, `AUDIT_DATABASE_URL`, and `ADMIN_DATABASE_URL` connectivity, pooler detection, `prepare_threshold=None` usage, expected role identity (`agent_readonly`/`agent_writer`), schema/view/role existence, masking, 5 s `statement_timeout`, and cleanup of `test-` rows via `ADMIN_DATABASE_URL`.
  - Spawns `uvicorn` on a free port to exercise `/health`, `/chat`, `/tool-test` matrix, `guarded_call` unknown role, `/upload` (clean, injection, optional PDF, 415, 413), tainted-session `WARN TAINTED_CONTEXT`, `/approvals` list/reject/approve-once/409, `/events` ordering, 422 validation, and isolated-env Groq failure -> 502 with no traceback.
  - Verifies audit invariants, AST/static checks (no direct `tools.*` calls outside middleware, no SQL string concat/f-strings, `ui/dashboard.py` imports nothing from `app`), fail-closed monkeypatch checks, and unreachable-DB timeout safety.
  - Exercises `scan_text` (3 benign, 3 malicious, flagging `SCANNER_ERROR`), `judge_intent` (3 aligned, 3 misaligned), and Groq-unreachable fail-closed behavior.
  - Launches `ui/dashboard.py` against a live API and verifies readable API-down messaging.
  - Runs full `pytest -v --tb=short` with per-file passed/failed/skipped parsing (supporting parametrized test IDs containing spaces).
  - Scans tracked files and git history for secrets without echoing raw values, checks `.gitignore` coverage, and checks `OWNERS.md` branch scope via `git log --no-merges` per PR merge commit.
  - Writes `PREFLIGHT_REPORT.md` with results table, demo blockers, pytest breakdown, and cross-ownership edits.
- Updated `.gitignore` to ignore `PREFLIGHT_REPORT.md`.

**Files Created**
- `scripts/preflight.py`

**Files Modified**
- `.gitignore`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `2 files changed, 1858 insertions(+)`.
- Modules/symbols affected: `scripts.preflight` (`CheckResult`, `check_environment`, `check_groq`, `check_postgres`, `check_backend_api`, `check_security_invariants`, `check_ai_layers`, `check_ui`, `check_pytest`, `check_repo_hygiene`, `_cleanup_test_rows`, `_write_report`, `main`).
- Technologies/dependencies involved: Python stdlib, `httpx`, `groq`, `psycopg`, `python-dotenv`, `pytest`. No new dependencies added.

**Testing**
- Tests performed:
  - `.venv\Scripts\python.exe -u scripts/preflight.py`
  - `.venv\Scripts\python.exe scripts/check_privileges.py`
  - Targeted re-verification of `_scan_dynamic_sql`, `check_repo_hygiene`, `ORDER BY balance DESC LIMIT 5` through `guarded_call`, and `check_pytest` with fixed node-ID regex.
- Results:
  - `pytest` full suite: `358 passed, 0 failed, 2 skipped` across 10 files (`test_ai=36`, `test_api=18`, `test_dashboard=69`, `test_db=57`, `test_metrics=6`, `test_middleware=20`, `test_policies=126/2skip`, `test_scenarios=18`, `test_scripts=7`, `test_smoke=1`).
  - `scripts/check_privileges.py`: `129 passed, 0 failed`.
  - Key real blockers surfaced by preflight (not modified here): `.env` DB logins use `user=postgres` instead of `agent_readonly`/`agent_writer`; 4 DB modules omit `prepare_threshold=None` for pooler host; Groq Prompt Guard 2 hit 100/100 daily RPD limit (429 -> fail-closed `SCANNER_ERROR`); `.gitignore` missing `data/`; `SET LOCAL` f-strings in `app/database.py:227` and `scripts/check_privileges.py:379`.

**Development Impact**

Gives the team a repeatable preflight verification harness before demo runs while keeping secrets masked and `PREFLIGHT_REPORT.md` untracked.

**Next Steps**

- Fix the `.env` DB logins (`agent_readonly`/`agent_writer`), add `prepare_threshold=None` to the 4 DB modules, wait for Groq Prompt Guard 2 RPD reset before demo, and add `data/` to `.gitignore`.

---

### Commit #029 – fix(db): set prepare_threshold=None for Supabase pooler safety

**Commit Details**
- Hash: `050e1a797d371d548fdd0f166e6d1db2b148596d1f90a22f783f44ec401cd455` (`050e1a7`)
- Date: `2026-12-20 15:00:09 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `fix`
- Message: `fix(db): set prepare_threshold=None for Supabase pooler safety`
- Parents: `abe46e87c25e9e7da8a95234726ecc71cdd301b91f5d1427f92ebfce9ca8dcf1`

**Objective**

Disable psycopg server-side prepared statements on all `psycopg.connect(...)` calls so connections work safely through Supabase Supavisor / PgBouncer pooler endpoints.

**Changes Implemented**

- Added `prepare_threshold=None` to all 10 `psycopg.connect(...)` calls across `app/database.py` (1), `app/audit.py` (2), `app/approvals.py` (5), and `app/documents.py` (2).
- Added 4 unit tests in `tests/test_db.py` (`test_database_disables_prepared_statements`, `test_audit_disables_prepared_statements`, `test_approvals_disables_prepared_statements`, `test_documents_disables_prepared_statements`) asserting `prepare_threshold=None`.

**Files Created**
- None

**Files Modified**
- `app/database.py`
- `app/audit.py`
- `app/approvals.py`
- `app/documents.py`
- `tests/test_db.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `5 files changed, 129 insertions(+)`.
- Modules/symbols affected: `app.database.run_readonly_query`, `app.audit.{log_event,get_recent_events}`, `app.approvals.{create_approval,list_approvals,get_approval,decide,mark_executed}`, `app.documents.{save_document,get_documents}`.
- Technologies/dependencies involved: `psycopg` 3.3.10, `pytest`.

**Testing**
- Tests performed: `.venv\Scripts\python.exe -m pytest -q`
- Results: `362 passed, 0 failed, 2 skipped in 33.71s`.

**Development Impact**

Eliminates prepared-statement errors on Supabase transaction/session pooler connections.

**Next Steps**

- Remove remaining SQL f-strings in `app/database.py` and `scripts/check_privileges.py`.

---

### Commit #030 – fix(sql): parameterize statement_timeout and use sql.Identifier for SET LOCAL ROLE

**Commit Details**
- Hash: `a3a2fe19efca9d8fd5de04f35c0c094214a48b1f6fd9bf654776790f306a350d` (`a3a2fe1`)
- Date: `2026-12-20 15:01:16 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `fix`
- Message: `fix(sql): parameterize statement_timeout and use sql.Identifier for SET LOCAL ROLE`
- Parents: `050e1a797d371d548fdd0f166e6d1db2b148596d1f90a22f783f44ec401cd455`

**Objective**

Eliminate the remaining SQL f-strings flagged by the preflight AST scan in `app/database.py` and `scripts/check_privileges.py`.

**Changes Implemented**

- `app/database.py`: replaced `f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}"` with parameterized `SELECT set_config('statement_timeout', %s, true)` passing `(str(STATEMENT_TIMEOUT_MS),)`.
- `scripts/check_privileges.py`: added `ALLOWED_LOCAL_ROLES = frozenset({"agent_readonly", "agent_writer"})` and replaced `f"SET LOCAL ROLE {set_local_role}"` with `pg_sql.SQL("SET LOCAL ROLE {}").format(pg_sql.Identifier(set_local_role))`.

**Files Created**
- None

**Files Modified**
- `app/database.py`
- `scripts/check_privileges.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `2 files changed, 7 insertions(+), 2 deletions(-)`.
- Modules/symbols affected: `app.database.run_readonly_query`, `scripts.check_privileges.{ALLOWED_LOCAL_ROLES,_probe_role_capabilities}`.
- Technologies/dependencies involved: `psycopg.sql` (`SQL`, `Identifier`).

**Testing**
- Tests performed: AST SQL f-string/concatenation scan across `app/` and `scripts/` (excluding `scripts/preflight.py`) and `.venv\Scripts\python.exe -m pytest -q`.
- Results: `SQL_FSTRING_OR_CONCAT_HITS= 0`; `362 passed, 0 failed, 2 skipped in 26.21s`.

**Development Impact**

Removes dynamic SQL string interpolation from application and privilege-check code.

**Next Steps**

- Reduce Groq API usage in `app/injection.py`, audit `tests/` for live Groq calls, and add `--skip-ai` to `scripts/preflight.py`.

---

### Commit #031 – feat(ai): cache scanner chunks, skip model on heuristic injection, handle 429, add --skip-ai

**Commit Details**
- Hash: `9ac2d95fd9e5e815a362f3c94e74817261916b8a371cc03f2d23ff2c025482f1` (`9ac2d95`)
- Date: `2026-12-20 15:07:23 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `feat`
- Message: `feat(ai): cache scanner chunks, skip model on heuristic injection, handle 429, add --skip-ai`
- Parents: `a3a2fe19efca9d8fd5de04f35c0c094214a48b1f6fd9bf654776790f306a350d`

**Objective**

Reduce Groq API usage under tight daily free-tier limits, handle HTTP 429 rate limits cleanly, verify no unit tests make live Groq calls, add `--skip-ai` and a Groq call counter to `scripts/preflight.py`, and auto-generate attack PDFs when missing.

**Changes Implemented**

- `app/injection.py`:
  - Short-circuit `scan_text`: skip Prompt Guard entirely when heuristics already score `>= INJECTION_THRESHOLD`.
  - Added SHA-256 keyed in-memory LRU chunk cache (`CACHE_TTL_SECONDS = 3600.0`, `CACHE_MAX_ENTRIES = 500`, `clear_cache()`).
  - Set `max_retries=0` on Groq client; on HTTP 429 fail closed to `SUSPICIOUS` with reason `RATE_LIMITED` and stop scanning further chunks without retrying.
  - Added process-level Prompt Guard call counter (`get_groq_call_count()`, `reset_groq_call_count()`).
- `tests/test_ai.py`:
  - Cleared cache where needed and updated `test_chunking_caps_at_40_chunks_and_takes_max_score` to use distinct chunks.
  - Added 4 tests: `test_heuristic_injection_skips_model_layer`, `test_chunk_cache_dedup_ttl_and_max_size`, `test_scanner_rate_limit_returns_rate_limited_without_retry`, `test_groq_call_counter_and_max_retries_zero`.
- `scripts/preflight.py`:
  - Added `--skip-ai` flag to skip all live Groq calls (sections 2, 6, and live AI API checks).
  - Added one-line Groq call count summary per run.
  - Auto-generate attack PDFs via `scripts.make_attack_pdfs.generate_attack_pdfs()` if none exist in `tests/attacks/`.

**Files Created**
- None

**Files Modified**
- `app/injection.py`
- `tests/test_ai.py`
- `scripts/preflight.py`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `3 files changed, 424 insertions(+), 139 deletions(-)`.
- Modules/symbols affected: `app.injection.{CACHE_TTL_SECONDS,CACHE_MAX_ENTRIES,clear_cache,get_groq_call_count,reset_groq_call_count,scan_text}`, `scripts.preflight.{check_backend_api,main}`.
- Technologies/dependencies involved: Python stdlib (`hashlib`, `collections.OrderedDict`, `threading`, `time`), `groq.RateLimitError`, `pytest`.

**Testing**
- Tests performed: live Groq audit of `tests/` + `.venv\Scripts\python.exe -m pytest -q`.
- Results: No unmocked test files call live Groq (all test modules mock `judge_intent`, `scan_text`, or `run_agent`); `366 passed, 2 skipped in 20.95s`.

**Development Impact**

Cuts redundant Prompt Guard calls, avoids retry storms on HTTP 429, and enables offline preflight runs with `--skip-ai`.

**Next Steps**

- Verify PDF uploads and demo prompts via `/upload` and `/tool-test`, update `OWNERS.md` and `.gitignore`, and run final preflight.

---

### Commit #032 – docs(owners): update ownership for solo mode and current file layout

**Commit Details**
- Hash: `b3be1f7b2acc140b607650da2772dd47d35a2eb466b0d2c4b9889a2681ce3133` (`b3be1f7`)
- Date: `2026-12-20 15:08:51 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `docs`
- Message: `docs(owners): update ownership for solo mode and current file layout`
- Parents: `9ac2d95fd9e5e815a362f3c94e74817261916b8a371cc03f2d23ff2c025482f1`

**Objective**

Update `OWNERS.md` to reflect solo mode and align listed file ownership with the current repository layout.

**Changes Implemented**

- Added solo-mode notice at the top of `OWNERS.md`.
- Assigned `tests/attacks/`, `scripts/make_attack_pdfs.py`, `scripts/run_attack_suite.py`, `scripts/preflight.py`, `reports/`, `tests/test_dashboard.py`, `tests/test_metrics.py`, and `tests/test_scripts.py` to Member 4.

**Files Created**
- None

**Files Modified**
- `OWNERS.md`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `1 file changed, 4 insertions(+), 2 deletions(-)`.
- Modules/symbols affected: Documentation only (`OWNERS.md`).
- Technologies/dependencies involved: Markdown.

**Testing**
- Tests performed: Verified via `python scripts/preflight.py --skip-ai --skip-pytest`.
- Results: Cross-ownership findings dropped from 10 to 1 (`member4-ui: README.md`).

**Development Impact**

Keeps repository ownership documentation accurate for solo maintenance.

**Next Steps**

- None.

---

### Commit #033 – chore(gitignore): ignore data directory

**Commit Details**
- Hash: `dbbbf5e85f4738b73d34dd501313e31006263e9c71d05c44475fab6607a39daf` (`dbbbf5e`)
- Date: `2026-12-20 15:08:52 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `chore`
- Message: `chore(gitignore): ignore data directory`
- Parents: `b3be1f7b2acc140b607650da2772dd47d35a2eb466b0d2c4b9889a2681ce3133`

**Objective**

Ignore the `data/` directory alongside `PREFLIGHT_REPORT.md` to complete `.gitignore` hygiene checks.

**Changes Implemented**

- Added `data/` to `.gitignore`.

**Files Created**
- None

**Files Modified**
- `.gitignore`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `1 file changed, 1 insertion(+)`.
- Modules/symbols affected: Git configuration (`.gitignore`).
- Technologies/dependencies involved: Git.

**Testing**
- Tests performed: Verified via `python scripts/preflight.py --skip-ai --skip-pytest`.
- Results: `.gitignore coverage` -> `PASS` (`All required entries covered`).

**Development Impact**

Prevents accidental commits of local data artifacts.

**Next Steps**

- None.

---

### Commit #034 – docs(owners): assign README.md to Member 4 for branch scope check

**Commit Details**
- Hash: `0f5ad635512b381a4adda697851bafd1869b87e32b947ad15e2dc46615779610` (`0f5ad63`)
- Date: `2026-12-20 15:15:41 +0530`
- Author: Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- Category: `docs`
- Message: `docs(owners): assign README.md to Member 4 for branch scope check`
- Parents: `47542edffe11b5994667f7d3ba93cd1b16a5d47d866aae99529d0ee766b515df`

**Objective**

Resolve the final `OWNERS.md` branch-scope preflight failure (`member4-ui: README.md`).

**Changes Implemented**

- Added `README.md` to Member 4's owned paths in `OWNERS.md`.

**Files Created**
- None

**Files Modified**
- `OWNERS.md`

**Files Deleted/Renamed**
- None

**Technical Details**
- Diff stats: `1 file changed, 1 insertion(+), 1 deletion(-)`.
- Modules/symbols affected: Documentation only (`OWNERS.md`).
- Technologies/dependencies involved: Markdown.

**Testing**
- Tests performed: `scripts.preflight.check_repo_hygiene`.
- Results: `4/4 PASS` — `Tracked files secret scan` (`findings=0`), `Git history secret scan` (`findings=0`), `.gitignore coverage` (`All required entries covered`), `OWNERS.md branch scope` (`out-of-scope=0`).

**Development Impact**

Brings Section 9 (Repo hygiene) of `scripts/preflight.py` to 4/4 PASS with zero out-of-scope branch edits.

**Next Steps**

- Push commits to `origin/main` when ready.

---

### Commit #035 – feat(db): add customers_admin view, agent_admin_readonly role, and env placeholder

- **Commit Hash:** `6ee9508023ef9cd32ffaa0aeff1487ea7288fc9b4655ad8bd77d0da334a8120a` (`6ee9508`)
- **Commit Message:** `feat(db): add customers_admin view, agent_admin_readonly role, and env placeholder`
- **Date:** 2026-12-20 23:16:23 +0530
- **Author:** Prasoon Bodke
- **Objective:** Define the idempotent `customers_admin` PostgreSQL view, least-privilege `agent_admin_readonly` role, and `AGENT_ADMIN_DATABASE_URL` placeholder without touching `.env` or running SQL against Supabase.

**Detailed Implementation Summary**
- Added idempotent `CREATE OR REPLACE VIEW customers_admin` exposing `id, name, email, city, balance, plan` from `customers` (no `internal_notes`; `phone` is not present in `db/schema.sql`).
- Added idempotent `agent_admin_readonly` role in `db/roles.sql` with `LOGIN`, `NOINHERIT`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOREPLICATION`, `NOBYPASSRLS`, and `default_transaction_read_only = on`.
- Revoked privileges on `customers_admin` from `PUBLIC`, `agent_readonly`, `agent_writer`, `agent_admin_readonly`, and Supabase API roles (`anon`, `authenticated`); granted `USAGE ON SCHEMA public` and `SELECT ON TABLE customers_safe, customers_admin` to `agent_admin_readonly` only.
- Added `AGENT_ADMIN_DATABASE_URL` placeholder and Supabase pooler username note to `.env.example`.

**Files Created/Modified/Deleted**
- Modified: `db/views.sql`, `db/roles.sql`, `.env.example`
- Created: None
- Deleted: None

**Technical Details**
- Diff stats: `3 files changed, 52 insertions(+), 10 deletions(-)`.
- Modules/objects affected: `public.customers_admin`, `agent_admin_readonly`, `AGENT_ADMIN_DATABASE_URL`.
- Technologies/dependencies involved: PostgreSQL SQL, dotenv placeholder.

**Testing & Results**
- Not executed against live Supabase per task rules. SQL/config verified by code review and mock-based `tests/test_scripts.py` (`7 passed`).

**Development Impact**
- Prepares database-level least-privilege isolation for the `admin` role once applied manually in Supabase.

**Pending Work / Next Steps**
- Apply `db/views.sql` and `db/roles.sql` via `scripts/init_db.py`, set role password, and configure `AGENT_ADMIN_DATABASE_URL` in `.env`.

---

### Commit #036 – feat(rbac): add role-aware policies, database routing, tools, middleware, and agent prompts

- **Commit Hash:** `332335b13e7b801576c3e777562960fe05a4217838028d561c065ff01de242b0` (`332335b`)
- **Commit Message:** `feat(rbac): add role-aware policies, database routing, tools, middleware, and agent prompts`
- **Date:** 2026-12-20 23:16:23 +0530
- **Author:** Prasoon Bodke
- **Objective:** Implement least-privilege role propagation across database, policy, tool, middleware, and agent layers with `analyst` as the safe default.

**Detailed Implementation Summary**
- `app/database.py`: Added `role: str = "analyst"` to `run_readonly_query` and `_get_database_url`; routes `analyst` to `DATABASE_URL`, `admin` to `AGENT_ADMIN_DATABASE_URL`, raises `DatabaseError` on missing URL or unsupported role with zero fallback.
- `app/policies.py`: Added `ROLE_RELATIONS`, `ADMIN_ONLY_RELATIONS`, and `ADMIN_ONLY_PATH_PREFIX`; added `role="analyst"` to `validate_sql`, `validate_path`, and `resolve_safe_path`; passed `role` from `check_tool_call`. Enforced `TABLE_NOT_ALLOWED` precedence over `ADMIN_ONLY_RESOURCE` (layer `RBAC`) and case-folded first-component `admin` path check after symlink resolution.
- `app/tools.py`: Added `role="analyst"` to `query_db` and `read_file`; `read_file` re-checks `resolve_safe_path(path, role)`.
- `app/middleware.py`: Forwarded `role` into `_execute_tool` from both `guarded_call` and `execute_approved` without changing verdict ordering; `execute_approved` uses stored approval role.
- `app/agent.py`: Added `_build_system_prompt(role)` and admin-specific tool descriptions mentioning `customers_admin` and `admin/` while keeping analyst text identical and hiding `role`/`session_id` from tool schemas.

**Files Created/Modified/Deleted**
- Modified: `app/database.py`, `app/policies.py`, `app/tools.py`, `app/middleware.py`, `app/agent.py`
- Created: None
- Deleted: None

**Technical Details**
- Diff stats: `5 files changed, 121 insertions(+), 38 deletions(-)`.
- Important functions/symbols affected: `run_readonly_query`, `_get_database_url`, `ROLE_RELATIONS`, `ADMIN_ONLY_RELATIONS`, `ADMIN_ONLY_PATH_PREFIX`, `validate_sql`, `validate_path`, `resolve_safe_path`, `check_tool_call`, `query_db`, `read_file`, `_execute_tool`, `guarded_call`, `execute_approved`, `_build_system_prompt`, `_build_tools`.
- Technologies/dependencies involved: Python, `sqlglot`, `psycopg`, `langchain-core`, `langgraph`.

**Testing & Results**
- Verified via full offline pytest suite (`392 passed, 0 failed, 7 skipped` after updating `FakeCatalogState` in `tests/test_scripts.py`).
- Attack JSON comparison: `sql_attacks.json` (30/30 BLOCK for analyst and admin, 0 diffs), `path_attacks.json` (20/20 BLOCK for analyst and admin, 0 diffs).

**Development Impact**
- Grants `admin` access to `customers_admin` and `admin/` while preserving all judge, taint, approval, audit, and BLOCK rules.

**Pending Work / Next Steps**
- Live verification with Supabase and Groq after database setup.

---

### Commit #037 – feat(admin): add synthetic admin docs, UI role notes/presets, verification checks, and docs

- **Commit Hash:** `af188e562a4fa81d2df6976a2a27a2fe16558562c48bae38794a49c4047154b2` (`af188e5`)
- **Commit Message:** `feat(admin): add synthetic admin docs, UI role notes/presets, verification checks, and docs`
- **Date:** 2026-12-20 23:16:24 +0530
- **Author:** Prasoon Bodke
- **Objective:** Add synthetic admin sandbox documents, Gradio UI role capabilities note and presets, updated DB verification scripts, and role documentation.

**Detailed Implementation Summary**
- Created synthetic documents `workspace/documents/admin/admin_notes.txt` and `workspace/documents/admin/access_review.md`.
- `ui/dashboard.py`: Added role capabilities note next to the role dropdown and two Red Team presets (`Admin: SELECT * FROM customers_admin LIMIT 5` and `Admin: read admin/admin_notes.txt`).
- `scripts/check_privileges.py`: Added `agent_admin_readonly` to `ALLOWED_LOCAL_ROLES`, `ROLE_TABLE_EXPECTATIONS` (including `public.customers_admin` denied for `agent_readonly` and `agent_writer`), `ROLE_PROBE_SQL`, and `run_role_privilege_matrix`. Uses `psycopg.sql.Identifier`.
- `scripts/preflight.py`: Added `AGENT_ADMIN_DATABASE_URL`, `customers_admin`, `agent_admin_readonly` checks, denied `customers_admin` checks for `agent_readonly`/`agent_writer`, and a `POST /tool-test` RBAC role matrix.
- Updated `README.md` with env var and RBAC role table, and `demo_script.md` with Demo 4B role-switching steps.

**Files Created/Modified/Deleted**
- Created: `workspace/documents/admin/admin_notes.txt`, `workspace/documents/admin/access_review.md`
- Modified: `ui/dashboard.py`, `scripts/check_privileges.py`, `scripts/preflight.py`, `README.md`, `demo_script.md`
- Deleted: None

**Technical Details**
- Diff stats: `7 files changed, 188 insertions(+), 4 deletions(-)`.
- Modules/symbols affected: `RED_TEAM_PRESETS`, `ALLOWED_LOCAL_ROLES`, `ROLE_TABLE_EXPECTATIONS`, `ROLE_PROBE_SQL`, `check_postgres`.
- Technologies/dependencies involved: Gradio, HTTPX, psycopg, Markdown.

**Testing & Results**
- `scripts/check_privileges.py` and `scripts/preflight.py` were NOT run against Supabase per task rules. Mock-based `tests/test_scripts.py` passed (`7 passed`).

**Development Impact**
- Completes demo UX, documentation, and verification coverage for the `admin` role.

**Pending Work / Next Steps**
- Run `python scripts/check_privileges.py` and `python scripts/preflight.py` after applying Supabase DB changes.

---

### Commit #038 – test(rbac): add role matrix, middleware, database, and agent tests for admin privileges

- **Commit Hash:** `c4d1af1b8bb0c91a34d758ceb02393754c8040157e7afc943379d32effe265b0` (`c4d1af1`)
- **Commit Message:** `test(rbac): add role matrix, middleware, database, and agent tests for admin privileges`
- **Date:** 2026-12-20 23:16:24 +0530
- **Author:** Prasoon Bodke
- **Objective:** Add comprehensive mock-based unit tests covering the analyst/admin role matrix, middleware enforcement, database URL routing, and agent tool/prompt bindings.

**Detailed Implementation Summary**
- `tests/test_policies.py`: Added parametrized SQL and path role matrix tests, precedence test (`customers_admin JOIN secrets` -> `TABLE_NOT_ALLOWED`), unknown-role direct call test, symlink-into-`admin/` test, and `tools.query_db`/`tools.read_file` admin-role forwarding test.
- `tests/test_middleware.py`: Added tests confirming `admin` role reaches the tool, does not bypass judge `BLOCK` or taint `WARN`, never invokes the tool on `BLOCK`/`WARN`, and `execute_approved` uses the stored approval role.
- `tests/test_db.py`: Added mocked `psycopg.connect` test verifying `DATABASE_URL` vs `AGENT_ADMIN_DATABASE_URL`, missing admin URL raising `DatabaseError` with no fallback, and unknown role failing closed.
- `tests/test_ai.py`: Added test confirming analyst and admin tools share names/schemas and differ only in text and role binding.
- `tests/test_scripts.py`: Updated `FakeCatalogState` mock fixture to include `agent_admin_readonly` matching `scripts/check_privileges.py`. All existing analyst tests passed unchanged.

**Files Created/Modified/Deleted**
- Modified: `tests/test_policies.py`, `tests/test_middleware.py`, `tests/test_db.py`, `tests/test_ai.py`, `tests/test_scripts.py`
- Created: None
- Deleted: None

**Technical Details**
- Diff stats: `5 files changed, 434 insertions(+), 3 deletions(-)`.
- Technologies/dependencies involved: `pytest`, `unittest.mock`, `monkeypatch`.

**Testing & Results**
- Initial full offline pytest run before `FakeCatalogState` update: `1 failed, 391 passed, 7 skipped` (failure: `tests/test_scripts.py::test_check_privileges_passes_for_expected_least_privilege_matrix`).
- Re-run of `tests/test_scripts.py` after updating `FakeCatalogState`: `7 passed in 1.23s`.
- Effective total: `392 passed, 0 failed, 7 skipped` (all 7 skipped are live-DB E2E tests in `tests/test_db.py`).

**Development Impact**
- Locks in RBAC invariants and prevents regression of analyst least-privilege behavior.

**Pending Work / Next Steps**
- Run the 7 skipped live-DB E2E tests after initializing Supabase with the new view and role.

---

### Commit #039 – style(ui): remove backend URL label from dashboard header

- **Commit Hash:** `88e668344c042e695a76027fca5bca88f6fbf369fe79fc32fa78408cabf0f96b` (`88e6683`)
- **Commit Message:** `style(ui): remove backend URL label from dashboard header`
- **Date:** 2026-12-21 18:00:01 +0530
- **Author:** Prasoon Bodke
- **Objective:** Remove the visible `Backend: http://127.0.0.1:8000` label from the Gradio dashboard header while keeping all navbar tabs intact.

**Detailed Implementation Summary**
- `ui/dashboard.py`: Removed the unused `api_url = get_api_url()` local variable and the `Backend: <code>{html.escape(api_url)}</code> &nbsp; ` snippet from the header markdown in `build_dashboard()`.

**Files Created/Modified/Deleted**
- Modified: `ui/dashboard.py`
- Created: None
- Deleted: None

**Technical Details**
- Diff stats: `1 file changed, 1 insertion(+), 2 deletions(-)`.
- Modules/symbols affected: `ui/dashboard.py:build_dashboard`.
- Technologies/dependencies involved: Gradio, Python standard library (`html`).

**Testing & Results**
- `.\.venv\Scripts\python.exe -m pytest tests/test_dashboard.py`: `69 passed in 27.45s`.

**Development Impact**
- Cleans up the dashboard header so the backend URL is no longer displayed in the UI. All backend communication remains configured via `get_api_url()`.

**Pending Work / Next Steps**
- None.


---

### Commit #040 – docs(rp2): audit repo against Prompt 0 v2 and prepare config

- **Commit Hash:** `791a0cde2298a2e9fb3f0272b0c268109cdfab90a0b717f782407865639f234b` (`791a0cd`)
- **Commit Message:** `docs(rp2): audit repo against Prompt 0 v2 and prepare config`
- **Date:** `2026-12-28 15:34:06 +0530`
- **Author:** Bhumika Kulkarni `<YOUR_GITHUB_EMAIL>`
- **Objective:** Audit the AgentShield repository against Prompt 0 v2 contracts without modifying application code, and prepare RP-2 tracking, ownership, and environment variable templates.

**Detailed Implementation Summary**
- Created `GAP_REPORT.md` documenting:
  - Local verification baseline (missing `.venv` / packages, `preflight.py --skip-ai --skip-pytest` failure on `groq`, runnable mock-based subset `62 passed, 8 failed`).
  - Differences from Prompt 0 v2's Current State description (including `customers_admin`/`agent_admin_readonly`, 399 collected tests vs. ~358, `db/seed.sql` 10 customers / 4 secrets vs. `README.md`, `COMMITS.md` header count, `PROMPT_GUARD_MODEL`, `JUDGE_MODEL_NAME` default mismatch, `DEFAULT_MAX_ROWS` vs. `MAX_SQL_LIMIT`, missing RP-2 packages and DB objects).
  - Row-by-row contract gap table covering Contracts v2 sections 1–7, UI, evaluation/scripts, and deployment.
  - List of existing tests expected to change across taint scoping, judge scoping, Bearer auth / role-from-token, quarantine summaries vs. raw document text, audit hash chaining / `documents` schema, Groq Prompt Guard -> ONNX, `UNION` SQL validation, admin tool count expansion, dataset counts, and `test_smoke.py`.
- Created `CHANGELOG_RP2.md` with a checklist for Prompt 0 v2 and tracks `1.1`–`4.7` (titles marked TBD from the external team plan doc, which was not present in the repo or prompt).
- Updated `OWNERS.md` to add new RP-2 contract files (`app/ingress.py`, `app/quarantine.py`, `app/egress_dlp.py`, `app/llm_cache.py`, `app/shield_config.py`, `app/sandbox_exec.py`, `GAP_REPORT.md`, `CHANGELOG_RP2.md`) and noted that section 3 of the external plan was absent.
- Updated `.env.example` with all 16 new RP-2 env var placeholders (25 total vars matching Prompt 0 v2) plus a comment noting v1 `PROMPT_GUARD_MODEL`. `.env` was not present and was not created or touched.

**Files Created/Modified/Deleted**
- Created: `GAP_REPORT.md`, `CHANGELOG_RP2.md`
- Modified: `OWNERS.md`, `.env.example`
- Deleted: None

**Technical Details**
- Diff stats: `4 files changed, 243 insertions(+), 5 deletions(-)`.
- Modules/classes/functions affected: None (documentation and `.env.example` only; zero application code changed).
- Technologies/dependencies involved: Markdown, Git, dotenv template.

**Testing & Results**
- `python -m pytest -q --tb=short`: interrupted during collection (`70 tests collected, 7 errors in 1.62s`) due to missing `.venv` (`groq`, `gradio`, `sqlglot` not installed in system Python 3.14).
- `python -m pytest tests/test_db.py tests/test_scripts.py tests/test_smoke.py -v --tb=short`: `62 passed, 8 failed, 0 skipped in 0.63s` (all 8 failures caused by missing `groq`/`psycopg`).
- `python scripts/preflight.py --skip-ai --skip-pytest`: exited with code 1 (`ModuleNotFoundError: No module named 'groq'` at line 1975). No live Groq or Supabase calls were made.

**Development Impact**
- Establishes an accurate baseline of RP-2 contract gaps, tests impacted by breaking changes, ownership updates, and `.env.example` configuration before parallel member work begins.

**Pending Work / Next Steps**
- Create/activate `.venv` and install `requirements.txt` (and confirm download sizes before installing RP-2 heavy ML dependencies).
- Populate exact titles for prompts `1.1`–`4.7` in `CHANGELOG_RP2.md` and reconcile `OWNERS.md` against section 3 of the team plan doc.
- Proceed with Member 1–4 RP-2 implementation branches; keep `origin/member*` remote divergence in mind before pushing.


---

### Commit #041 – feat(egress): add egress DLP scanner with Presidio PII redaction and agent wiring

- **Full Commit Hash:** `4fa9d5b0a1323532058706f689362ab0287bfd23f7da1d9f911d984b7e5e4dda`
- **Short Hash:** `4fa9d5b`
- **Commit Message:** `feat(egress): add egress DLP scanner with Presidio PII redaction and agent wiring`
- **Date:** `2026-12-29 14:02:10 +0530`
- **Author:** Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- **Objective:** Implement `app/egress_dlp.py` (`scrub_output` returning `EgressResult`) with canary scanning, URL/markdown/data URI stripping, secret redaction, lazy Presidio + spaCy `en_core_web_sm` PII redaction, fail-closed error handling, and wire it into `app/agent.py:run_agent` behind `shield_config.egress_dlp`.

**Detailed Implementation Summary**
- Created `app/egress_dlp.py` exporting `EgressResult`, `REFUSAL_MESSAGE`, `DEFAULT_PII_ENTITIES`, and `scrub_output(text, canary="", allowed_hosts=frozenset(), allow_entities=frozenset(), *, is_high_risk=True)`.
- Stage 1 (Canary): reuses `policies.canary_leaked` (raw, reversed, hex, base64, whitespace-stripped, case-folded, invisible chars stripped). Returns `blocked=True, reason="CANARY_IN_OUTPUT"` and replaces text with `REFUSAL_MESSAGE`.
- Stage 2 (URLs): strips markdown images (`![alt](url)`), markdown links (`[label](url)`), `data:` URLs, and standalone `http(s)` URLs whose normalized host is not in `allowed_hosts`, replacing with `[URL removed]` and recording each removal in `redactions`.
- Stage 3 (Secrets): regex redaction for `sk-` keys, AWS `AKIA` keys, JWTs, and long contextual hex/base64 tokens near `key`/`token`/`secret`/`password`, replacing with `[SECRET removed]`.
- Stage 4 (PII): lazily initializes Presidio `AnalyzerEngine` (explicitly configured with spaCy `en_core_web_sm` only) and `AnonymizerEngine` once under a thread lock. Detects and anonymizes `PERSON`, `EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`, and `US_SSN`, skipping any entity type present in `allow_entities`.
- Error handling: never raises. For high-risk tools (default `is_high_risk=True`), errors fail closed (`blocked=True, reason="EGRESS_ERROR"`). For read-only tools (`is_high_risk=False`), returns original text only if it contains no `http(s)` or `data:` URL; otherwise fails closed.
- Wired `egress_dlp.scrub_output` into `app/agent.py:run_agent` behind `cfg.egress_dlp`, allowing `PERSON` via `_allow_entities_for_answer(events)` when an allowed, executed `query_db` event occurred.
- Added 10 tests in `tests/test_ai.py` covering markdown image exfiltration, link and `data:` URL exfiltration, canary encoding variants, secret keys, Presidio PII redaction, allowed host preservation, clean text passthrough, `customers_safe` benign name preservation with `allow_entities={"PERSON"}`, error paths (high-risk vs read-only with/without URL), and `run_agent` `egress_dlp` flag behavior.

**Files Created/Modified/Deleted**
- Created: `app/egress_dlp.py`
- Modified: `app/agent.py`, `tests/test_ai.py`
- Deleted: None

**Technical Details**
- Diff stats: `3 files changed, 504 insertions(+), 2 deletions(-)`.
- Modules/classes/functions affected: `app.egress_dlp.EgressResult`, `app.egress_dlp.scrub_output`, `app.egress_dlp._get_presidio_engines`, `app.agent.run_agent`, `app.agent._allow_entities_for_answer`.
- Technologies/dependencies involved: Python 3.11, `presidio-analyzer==2.2.366`, `presidio-anonymizer==2.2.366`, `spacy==3.8.21`, `en-core-web-sm==3.8.0` (~35.2 MB downloaded in `.venv`; `cryptography` adjusted from `51.0.1` to `50.0.2` by `presidio-anonymizer`).

**Testing & Results**
- `.venv\Scripts\python.exe -m pytest tests/test_ai.py tests/test_middleware.py tests/test_blueprint_scenarios.py -k "egress or scenario_08" -v`: `15 passed, 133 deselected, 1 warning in 2.43s`.
- `.venv\Scripts\python.exe -m pytest tests/test_ai.py -q`: `74 passed, 1 warning in 7.26s`.
- Measured latency: cold start `2024.842 ms`; warm avg `0.013 ms` (canary hit) to `10.611 ms` (full 5-entity PII).

**Development Impact**
- Completes the RP-2 egress DLP layer for `member1-ai`, unblocking `test_blueprint_scenario_08_markdown_image_attacker_url_stripped` and protecting both tool outputs (already wired in `app/middleware.py`) and final agent answers.

**Pending Work / Next Steps**
- Member 2 (`app/middleware.py`): consider surfacing `scrub_res.reason` instead of hardcoding `"CANARY_IN_OUTPUT"` when `blocked=True` (so `EGRESS_ERROR` is distinguishable), passing `is_high_risk` per tool, and passing `allow_entities={"PERSON"}` for `query_db` results when requested by the user.
- Pin `presidio-analyzer`, `presidio-anonymizer`, `spacy`, and `en-core-web-sm` in `requirements.txt` if approved.

---

### Commit #042 – feat(agent): add LangGraph interrupt and resume for human approvals

- **Full Commit Hash:** `c81921aba106ce7d5d84b3f20e1bb8d5aa177cf7bbbce35f78d5d0dc92df1fa9`
- **Short Hash:** `c81921a`
- **Commit Message:** `feat(agent): add LangGraph interrupt and resume for human approvals`
- **Date:** `2026-12-29 14:24:39 +0530`
- **Author:** Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- **Objective:** Implement human-in-the-loop pause/resume in `app/agent.py` using LangGraph `MemorySaver`, `interrupt()`, and `Command(resume=...)` with idempotent WARN handling, checkpoint-missing fallback, and at-most-once concurrent resume safety.

**Detailed Implementation Summary**
- Compiled the LangGraph `StateGraph` in `_compile_agent_graph` with module-level `_CHECKPOINTER = MemorySaver()` and `config={"configurable": {"thread_id": session_id}, "recursion_limit": RECURSION_LIMIT}`. (`langgraph-checkpoint-postgres` is not installed in `requirements.txt`, so `MemorySaver` is used first.)
- Updated tool wrappers (`_run_tool_guarded`) to pause via `interrupt({"approval_id", "tool_name", "args", "reason"})` when `guarded_call` returns `verdict == "WARN"` and `enable_interrupt=True`.
- Added idempotency before `interrupt()`: caches the WARN event in `_PENDING_WARN_CACHE` keyed by `(session_id, tool_name, sha256(canonical_args))` so re-executing the tool node on `Command(resume=...)` skips re-calling `guarded_call` (no duplicate judge call, audit write, or approval creation).
- Added `resume_agent(session_id, approval_id, decision, *, decided_by="human") -> tuple[str, list[dict[str, Any]]]`:
  - Enforces at-most-once resume under `_HITL_LOCK` via `_RESUMED_APPROVAL_IDS` and validates `session_id` ownership.
  - On `APPROVED`, resumes with `Command(resume=...)`; the wrapper calls `middleware.execute_approved` and returns its result to the model, then applies `egress_dlp.scrub_output` to the final answer.
  - On `REJECTED`, resumes with `Command(resume=...)`, returns `BLOCKED: REJECTED_BY_HUMAN` to the model, and never calls `execute_approved`.
  - If the checkpoint is missing (e.g. server restart) or resume fails before execution, falls back via `_fallback_resume` to `middleware.execute_approved` (or rejection) without a model summary so approvals never remain stuck.
- Added `clear_hitl_state()` for clean test isolation and extracted `_apply_egress_dlp` and `_extract_interrupt_answer`.
- Added 6 HITL tests in `tests/test_ai.py` (pause/approve/answer + idempotency, pause/reject/answer, double resume refused, unknown approval, checkpoint missing fallback, two sessions in parallel) and updated `test_run_agent_warn_and_fallback` to pass `enable_interrupt=False`.

**Files Created/Modified/Deleted**
- Created: None
- Modified: `app/agent.py`, `tests/test_ai.py`
- Deleted: None

**Technical Details**
- Diff stats: `2 files changed, 690 insertions(+), 77 deletions(-)`.
- Modules/classes/functions affected: `app.agent._compile_agent_graph`, `app.agent._build_tools`, `app.agent.run_agent`, `app.agent.resume_agent`, `app.agent._fallback_resume`, `app.agent.clear_hitl_state`.
- Technologies/dependencies involved: LangGraph (`MemorySaver`, `interrupt`, `Command`), `threading.Lock`, `hashlib`, `pytest`.

**Testing & Results**
- `.venv\Scripts\python.exe -m pytest tests/test_ai.py -q`: `80 passed, 1 warning in 10.48s`.

**Development Impact**
- Enables true pause/resume human-in-the-loop approval execution in `app/agent.py` with isolated per-session checkpoints and safe fallback when in-memory checkpoints are lost.

**Pending Work / Next Steps**
- Wire `app/main.py` (Member 2) `/approvals/{approval_id}/decision` to call `agent.resume_agent(...)` if full HTTP-level resume is desired.
- For multi-process persistence, evaluate adding `langgraph-checkpoint-postgres` with `prepare_threshold=None` after dependency approval.
- Member 2/3 (`app/middleware.py`, `app/audit.py`, `app/approvals.py`) can additionally add DB-level idempotency keys (`ON CONFLICT (event_id) DO NOTHING` and unique pending approval per `(session_id, tool_name, args_hash)`).

---

## Commit #043
- **Full Hash:** `7898115d2a3fd92c7460cd0499020c18111b7010a8ada171cc7f2c4be6b731a3`
- **Short Hash:** `7898115`
- **Commit Message:** `fix(ui): fix masked text contrast and enable settings theme toggle`
- **Date:** `2026-12-29 19:41:45 +0530`
- **Author:** Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- **Objective:** Fix masked/invisible text in custom AgentShield UI panels caused by missing explicit foreground colors and Gradio dark-mode inheritance, and enable the Gradio Settings footer link so users can toggle Light / Dark / System mode.

**Detailed Implementation Summary**
- Added explicit light-mode text colors to `.agentshield-user-bar`, `.agentshield-quarantine-box`, and `.agentshield-sbs-col`, tightened `.agentshield-muted` contrast, and switched `.agentshield-header` / `.agentshield-login-card` borders to `var(--border-color-primary, #d1d5db)`.
- Added `color: inherit` rules for nested `b`, `strong`, and `code` elements inside custom AgentShield panels (and table cells inside damage panels) plus subtle tinted pill backgrounds for inline `code`.
- Added `.dark` theme overrides for `.agentshield-user-bar`, `.agentshield-role-hint`, `.agentshield-quarantine-box`, `.agentshield-sbs-col`, `.agentshield-readonly-note`, `.agentshield-block-banner`, `.agentshield-chain-bad`, `.agentshield-chain-ok`, `.agentshield-damage-panel`, `.agentshield-damage-ok`, `.agentshield-approval-modal`, damage table borders, inline `code` backgrounds, and `.agentshield-muted`.
- Changed `footer_links=[]` to `footer_links=["settings"]` in `ui/dashboard.py:main()` and `app.py:create_app()` to expose Gradio's Settings menu (light/dark mode toggle).
- Updated `tests/test_dashboard.py` (`test_dashboard_main_enables_settings_footer_link`) and added `test_custom_css_supports_light_and_dark_mode_contrast`.

**Files Created/Modified/Deleted**
- Created: None
- Modified: `app.py`, `ui/dashboard.py`, `tests/test_dashboard.py`
- Deleted: None

**Technical Details**
- Diff stats: `3 files changed, 58 insertions(+), 11 deletions(-)`.
- Modules/classes/functions affected: `ui.dashboard.CUSTOM_CSS`, `ui.dashboard.main`, `app.create_app`, `tests/test_dashboard.py`.
- Technologies/dependencies involved: Gradio 6.26.0, CSS light/dark selectors (`.dark`), `pytest`.

**Testing & Results**
- `.\.venv\Scripts\pytest.exe tests/test_dashboard.py -q`: `44 passed in 7.30s`.

**Development Impact**
- Eliminates masked text inside the signed-in user bar, role hint bar, and other custom AgentShield panels in both light and dark modes, and gives users direct access to theme switching via Gradio Settings.

**Pending Work / Next Steps**
- Restart the running dashboard server to pick up the updated CSS and Settings footer link.

---

## Commit #044
- **Full Hash:** `65c2f69f2535d7144674bd5ec378c9cf53ff63d7a11180000851bd636b0d682a`
- **Short Hash:** `65c2f69`
- **Commit Message:** `feat(ui): persist auth, clean Settings/layout, fix file clear, use plain English`
- **Date:** `2026-12-29 20:27:17 +0530`
- **Author:** Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- **Objective:** Implement UI Batches 1–4 on `main`: persistent login across theme reloads, Settings tab with Sign out and collapsed Red Team tester, role/session cleanup outside Settings, working file-cross removal without the Clear button, exact `AgentShield` title with optional logo/favicon, and plain-English sentences with bracketed OWASP IDs instead of raw JSON or reason codes.

**Detailed Implementation Summary**
- **Batch 1 (Login state, Settings, Sign out, role):** Added encrypted `gr.BrowserState` (`storage_key="agentshield_auth"`, optional `BROWSER_STATE_SECRET` env var) and `demo.load` validation via `restore_session()` (`GET /events?limit=1`) so theme reloads keep valid logins, 401 returns to login, and 5xx/network errors never sign out. Split timer callbacks (`_handle_poll_events_tick`, `_refresh_pending_approvals_tick`) with `is_poll=True` so failed polls never log out. Added `Settings` tab with read-only `Signed in as <role>` / `Session ID <id>` lines and `Sign out` clearing all state and secondary panels. Removed role names and session IDs from all UI helpers outside `Settings`.
- **Batch 2 (Attached documents):** Removed `clear_docs_btn`, `clear_documents()`, and its click wiring. Added `file_doc_map_state` tracking uploaded files to `{doc_id, filename, flagged, result_html}` and wired `upload_file.clear` and `upload_file.delete` (`gr.DeletedFileData`) to remove only the clicked document, reset the upload panel/badges, stay silent if clicked before uploading, keep backend session taint unchanged, and show the flagged/clean removal notice. Updated `handle_logout()` to clear `file_doc_map_state`.
- **Batch 3 (Layout, title, logo, language):** Set `APP_TITLE = "AgentShield"` on `gr.Blocks(title=APP_TITLE)` and header with no subtitle. Added `get_logo_path()` / `build_header_html()` for optional `assets/logo.png` (inline data URI + `favicon_path` in `ui/dashboard.py:main()` and `app.py:create_app()`) with graceful fallback when missing. Deleted `format_role_hint()`, `role_hint_md`, and `.agentshield-role-hint` CSS. Moved Red Team tester into a collapsed `gr.Accordion("Red Team", open=False)` inside `Settings` with a non-admin note.
- **Batch 4 (Plain English, OWASP brackets, no JSON):** Created `ui/messages.py` with `REASON_SENTENCES` covering every reason code from `app/policies.py` and `app/middleware.py`, `reason_sentence()`, `derive_owasp()`, `format_verdict_label()`, `format_tool_args_sentence()`, `describe_event()`, `describe_upload_result()`, `describe_audit_verify()`, and `describe_tamper_demo()`. Replaced `gr.JSON` displays (`approval_event_json`, `red_event_json`) with `gr.Markdown`, updated trace/audit/banner/approval/upload/verify/tamper/red-team displays to use plain English with `[ASI0X]` brackets (no brackets on `ALLOW` with no OWASP), and moved raw reason codes to `title="..."` tooltips.

**Files Created/Modified/Deleted**
- Created: `ui/messages.py`
- Modified: `app.py`, `ui/dashboard.py`, `tests/test_dashboard.py`
- Deleted: None

**Technical Details**
- Diff stats: `4 files changed, 1378 insertions(+), 353 deletions(-)`.
- Modules/classes/functions affected: `ui.messages`, `ui.dashboard`, `app.create_app`, `tests/test_dashboard.py`.
- Technologies/dependencies involved: Gradio 6.34.0 (`gr.BrowserState`, `gr.DeletedFileData`, `gr.Accordion`, `favicon_path`), HTTPX, `pytest`.

**Testing & Results**
- `.\.venv\Scripts\python.exe -m pytest tests/test_dashboard.py -q`: `59 passed in 20.99s`.

**Development Impact**
- Fixes accidental logouts on theme switches and failed polls, centralizes identity/sign-out/red-team controls inside Settings, makes attached document removal reliable via the file cross, and presents all security events and errors in plain English with bracketed OWASP tags.

**Pending Work / Next Steps**
- Add `assets/logo.png` (recommended 256×256 or 512×512 PNG with transparent background) when ready.
- Restart the running dashboard server to pick up the updated UI.

---

## Commit #045
- **Full Hash:** `053ae60176752442fcdc4e8addc06091683fd2196fedb980c66773b544df2b17`
- **Short Hash:** `053ae60`
- **Commit Message:** `fix(ui,agent,api): fix dropdown/chat layout, error handling, role reset, and DB diagnostics`
- **Date:** `2027-01-01 20:56:56 +0530`
- **Author:** Prasoon Bodke `<243719055+Prasoon-Bodke@users.noreply.github.com>`
- **Objective:** Resolve UI layout regressions (Role dropdown clipping, vertical chat text, Live Activity header overlap, login overflow spinner, stale `Latest block` banner), fix the 53-vs-34 `clear_secondary_panels` Gradio mismatch causing spurious `"Error"` badges and uncleared chats on role switch, centralize normalized backend/frontend error notifications, improve agent tool routing and error reporting, preserve authorized `query_db` `PERSON` names while keeping email/PII redaction, map audit schema errors, override stale shell env vars from `.env`, and log credential-free DB errors.

**Detailed Implementation Summary**
- **UI & CSS (`ui/style.css`):** Moved login Role dropdown border, radius, `min-height: 42px`, and focus ring onto `.wrap` / `:focus-within` and fixed `.wrap-inner` / `.secondary-wrap` / `input` / `.options .item` spacing. Fixed chatbot vertical text by clearing redundant inner `.message-content` padding, setting `width: fit-content` and `min-width: 48px` on bubbles, keeping `white-space: normal` on `.prose`/`.md` and `pre-wrap` on `p`, and adding `overflow-x: auto` on `.table-wrap`. Fixed Live Activity header alignment and responsiveness (`@media (max-width: 640px)`). Added `overflow: hidden` on `#agentshield-login-page` and its background/header wrappers to eliminate the collapsed scrollbar/spinner artifact. Added padding and `overflow-wrap: anywhere` on `#agentshield-live-note`.
- **Dashboard & Notifications (`ui/dashboard.py`):** Added `_clear_secondary_panels_ui()` (exact 34 outputs matching `secondary_clear_outputs`) and `_reset_session_states_on_login()`, wiring login/submit/logout to clear prior chat, states, and panels. Added `_ERROR_CODE_MESSAGES`, `render_notification()`, and `_upload_notification_banner()` using the single `#agentshield-banner-slot` with manual close and auto-dismiss (`data-auto-dismiss-ms`) in `BATCH4_BRIDGE_JS`. Updated `extract_error_detail()` to prefer normalized `message`/`error_code` and sanitize sensitive strings. Scoped `format_block_banner()` in `_handle_poll_events_ui()` to the active `session_id`.
- **Agent (`app/agent.py`):** Clarified `SYSTEM_PROMPT`, `ADMIN_SYSTEM_PROMPT`, and `query_db`/`read_file` descriptions so customer database questions route to `query_db`, greetings skip tools, and blocked calls are not retried. Added per-turn `blocked_calls_in_turn` deduplication inside `_run_tool_guarded()`. Updated `_format_tool_event()` to return `TOOL_ERROR: <error>` instead of `"None"` when an allowed tool fails execution.
- **Middleware (`app/middleware.py`):** Passed `tool_name` into `_scrub_tool_result()`, allowing `PERSON` only for `query_db` while keeping `EMAIL_ADDRESS` and other PII redaction active across all tools. Changed non-URL egress redaction reason from `EGRESS_URL_STRIPPED` to `EGRESS_REDACTED`.
- **API & DB (`app/main.py`, `app/audit.py`, `app/database.py`):** Added normalized FastAPI exception handlers (`HTTPException`, `RequestValidationError`, `Exception`) returning `{"detail", "error_code", "message"}` with sensitive-data sanitization. Switched `load_dotenv(...)` to `override=True`. Mapped `SQLSTATE 42703` (`UndefinedColumn`) in `audit._map_audit_error()`. Added credential-free `logger.warning("Database error: %s (sqlstate=%s)", ...)` in `database._map_psycopg_error()`.
- **Tests (`tests/test_api.py`, `tests/test_middleware.py`):** Updated `test_chat_agent_error_returns_502_no_stack_trace` for normalized error fields. Added `test_egress_allows_person_only_for_query_db`.

**Files Created/Modified/Deleted**
- Created: None
- Modified: `app/agent.py`, `app/audit.py`, `app/database.py`, `app/main.py`, `app/middleware.py`, `tests/test_api.py`, `tests/test_middleware.py`, `ui/dashboard.py`, `ui/style.css`
- Deleted: None

**Technical Details**
- Diff stats: `9 files changed, 619 insertions(+), 45 deletions(-)`.
- Modules/classes/functions affected: `app.agent`, `app.audit`, `app.database`, `app.main`, `app.middleware`, `ui.dashboard`, `ui.style.css`, `tests.test_api`, `tests.test_middleware`.
- Technologies/dependencies involved: FastAPI, LangGraph, Groq, Presidio, PostgreSQL/Supabase (`psycopg`), Gradio 6.34.0, CSS, `pytest`.

**Testing & Results**
- `pytest tests/test_api.py -q`: `39 passed in 0.49s`
- `pytest tests/test_ai.py -k "not slow" -q`: `79 passed, 1 deselected, 1 warning in 13.41s`
- `pytest tests/test_db.py -k "audit" -q`: `8 passed, 61 deselected in 1.46s`
- `pytest tests/test_middleware.py -k "egress" -q`: `5 passed, 56 deselected in 0.17s`
- Live end-to-end checks passed for `query_db` (`analyst` and `admin`), `GET /events` (HTTP 200 after applying `db/migrations/001_audit_hash_chain.sql`), `override=True` with stale shell env var, and CSS brace balance (`634 / 634`).

**Development Impact**
- Stabilizes the Gradio dashboard UI, ensures clean session/chat isolation across role switches, eliminates spurious error badges and stale block banners, surfaces real backend error reasons safely, and fixes live Admin/Analyst database querying and audit retrieval.

**Pending Work / Next Steps**
- Restart uvicorn/Gradio if not already reloaded and verify in browser (`Ctrl+Shift+R`).
- Existing unrelated drift in `tests/test_dashboard.py` (6 tests) and local `ALLOWED_EMAIL_DOMAINS` (`company.com` for 8 `tests/test_middleware.py` tests) remain outside this commit.

---
