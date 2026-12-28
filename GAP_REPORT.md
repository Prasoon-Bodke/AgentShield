# AgentShield RP-2 Gap Report (Audit vs. Prompt 0 v2)

Generated on `2026-12-28` at commit `9834806` (`main`). No application code was changed.

## 1. Environment & Verification Baseline

- **Full `pytest` run (`python -m pytest -q --tb=short`):** **Interrupted during collection** (`70 tests collected, 7 errors in 1.62s`).
  - Cause: No `.venv/` directory exists in this clone, and default system Python (`3.14.3` at `C:\Users\kulka\AppData\Local\Python\pythoncore-3.14-64\python.exe`) lacks repo dependencies (`groq`, `gradio`, `sqlglot`, `psycopg`, `langgraph`, etc.). Python 3.12 and 3.11 also do not have those packages installed.
  - Collection errors (7 files): `tests/test_ai.py` (`groq`), `tests/test_api.py` (`groq`), `tests/test_dashboard.py` (`gradio`), `tests/test_metrics.py` (`groq`), `tests/test_middleware.py` (`groq`), `tests/test_policies.py` (`sqlglot`), `tests/test_scenarios.py` (`groq`).
  - Runnable subset (`python -m pytest tests/test_db.py tests/test_scripts.py tests/test_smoke.py -v --tb=short`): **`62 passed, 8 failed, 0 skipped` in `0.63s`** (all 8 failures are `ModuleNotFoundError: No module named 'groq'` or `'psycopg'`; `test_scripts.py` passed 7/7 and the mock-based persistence tests in `test_db.py` passed 55/55).
  - Prior recorded baseline in `COMMITS.md` (Commit #038, `c4d1af1`): `392 passed, 0 failed, 7 skipped` (399 collected tests; 7 live-DB E2E skips in `tests/test_db.py`). Commit #039 (`88e6683`) also recorded `tests/test_dashboard.py`: `69 passed`.
- **Preflight check (`python scripts/preflight.py --skip-ai --skip-pytest`):**
  - `--skip-ai` flag **exists** (`--skip-pytest` and `--skip-ai`).
  - Execution **exited with code 1** immediately at line 1975 (`from app import injection` -> `ModuleNotFoundError: No module named 'groq'`). No live Groq or Supabase calls were made.
- **`.env` file:** Not present (`Test-Path .env` -> `False`).

---

## 2. Differences from Prompt 0 v2 "Current State" Description

| # | Prompt 0 v2 Current State Claim | Actual Repository State | Source |
|---|---|---|---|
| 1 | Two tools (`query_db` on `customers_safe`, `read_file` in sandbox) | Also includes `customers_admin` view (unmasked `email`), `agent_admin_readonly` Postgres role (`AGENT_ADMIN_DATABASE_URL`), and `workspace/documents/admin/` scoped exclusively to `admin`. | `db/views.sql`, `db/roles.sql`, `app/policies.py` |
| 2 | "about 358 tests" | 221 `def test_` functions expanding via parametrize to **399 collected tests** (Commit #038 recorded `392 passed, 0 failed, 7 skipped`). Local run hit 7 collection errors due to missing `.venv`. | `tests/*.py`, `COMMITS.md` |
| 3 | Seed/README consistency | `db/seed.sql` seeds **10** synthetic customers and **4** synthetic secrets; `README.md` line 104 still states "20 synthetic customers & 3 fake secrets". | `db/seed.sql`, `README.md` |
| 4 | `COMMITS.md` header count | `COMMITS.md` line 12 header says `Total Documented Commits: 18`, while detailed entries run through Commit #039 (`88e6683`). | `COMMITS.md` |
| 5 | `PROMPT_GUARD_MODEL` env var | `app/injection.py` reads `PROMPT_GUARD_MODEL` (default `meta-llama/llama-prompt-guard-2-86m`), which is absent from both `.env.example` and Prompt 0 v2's env var list. | `app/injection.py` L253 |
| 6 | `JUDGE_MODEL_NAME` default mismatch | `app/judge.py` defaults to `openai/gpt-oss-20b`, while `.env.example` specifies `llama-3.1-8b-instant`. | `app/judge.py` L19, `.env.example` L3 |
| 7 | `DEFAULT_MAX_ROWS` vs `MAX_SQL_LIMIT` | `app/database.py` caps `run_readonly_query` at `DEFAULT_MAX_ROWS = 50`; `app/policies.py` sets `MAX_SQL_LIMIT = 100`. | `app/database.py` L22, `app/policies.py` L44 |
| 8 | RP-2 stack packages | `requirements.txt` contains 16 v1 packages only; none of `onnxruntime`, `optimum`, `tokenizers`, `pdfplumber`, `presidio-analyzer`, `presidio-anonymizer`, or `spacy`/`en_core_web_sm` are listed. | `requirements.txt` |
| 9 | Missing DB objects for RP-2 | `db/schema.sql` lacks `outbox`, `support_tickets`, `security_events` hash-chain columns and append-only trigger, and `documents` quarantine summary / ingress flags columns. `db/roles.sql` lacks `agent_rw`. | `db/schema.sql`, `db/roles.sql` |

---

## 3. Contract Gap Table (Prompt 0 v2)

| Contract Area | Module | Item / Function | Exists | Current Signature / State | Difference vs. Prompt 0 v2 |
|---|---|---|---|---|---|
| 1. Session | `app/session_state.py` | `SessionContext` dataclass | No | Absent (uses `_tainted_sessions: dict[str, str]`) | Needs `session_id, role, root_intent, canary, untrusted_seen, untrusted_entities (set[str] lower-case), quarantined_docs (list), llm_calls (int)`. |
| 1. Session | `app/session_state.py` | `create_context(session_id, role)` | No | Absent | Must return `SessionContext` with `canary = "CNRY-" + 16 random hex`. |
| 1. Session | `app/session_state.py` | `get_context(session_id)` | No | Absent | Must return `SessionContext \| None`. |
| 1. Session | `app/session_state.py` | `set_root_intent(session_id, text)` | No | Absent | Must store root intent on session context. |
| 1. Session | `app/session_state.py` | `mark_untrusted(session_id, entities, quarantined)` | No | Absent | Must set `untrusted_seen`, lower-cased `untrusted_entities`, and `quarantined_docs`. |
| 1. Session | `app/session_state.py` | `mark_tainted` / `is_tainted` | Yes | `mark_tainted(session_id: str, reason: str) -> None`; `is_tainted(session_id: str) -> bool` | Currently backed by `_tainted_sessions`; must become wrappers over `SessionContext`. |
| 1. Config | `app/shield_config.py` | `ShieldConfig`, `PRESETS` (C0–C5), `get_config()` | No | File does not exist | Whole module missing (10 boolean flags, C0–C5 presets, `ALLOW_ABLATION=true` gate). |
| 2. Gateway | `app/main.py` | `POST /session` | No | Absent | Missing `{role, passcode} -> {token, session_id, role}`, HMAC signing with `SESSION_SECRET`, 12h expiry. |
| 2. Gateway | `app/main.py` | `Authorization: Bearer` enforcement | No | Zero auth on all endpoints | Every endpoint except `/health` and `/session` must require Bearer token (401 on missing/invalid); `role` must come only from token. |
| 2. Gateway | `app/main.py` | `GET /health` | Partial | `health() -> dict[str, str]` returning `{"status": "ok"}` | Must also return `ALLOW_SHIELD_OFF` and `ALLOW_ABLATION` flags. |
| 2. Gateway | `app/main.py` | `POST /chat` | Partial | `chat(payload: ChatRequest) -> ChatResponse` (`message, role, session_id, doc_ids`) | No auth; takes `role`/`session_id` from body; lacks `shield: bool = true` (403 unless `ALLOW_SHIELD_OFF=true`); passes raw `document_context` instead of summaries. |
| 2. Gateway | `app/main.py` | `POST /upload` | Partial | `upload(file: UploadFile, session_id: str) -> UploadResponse` | No auth; accepts `session_id` form field; allows only `.pdf/.txt/.md` (not `.csv`); calls `ingest.extract_text` + `injection.scan_text` instead of `ingress.scan_document` + `quarantine.summarize_document`. |
| 2. Gateway | `app/main.py` | `GET /events` | Partial | `get_events(limit: int = 50) -> list[ToolEvent]` | No auth; no filter params beyond `limit`. |
| 2. Gateway | `app/main.py` | `GET /approvals` | Partial | `list_approvals(status: str = "PENDING") -> list[dict]` | No auth. |
| 2. Gateway | `app/main.py` | `POST /approvals/{id}/decision` | Partial | `decide_approval(approval_id: str, payload: ApprovalDecisionRequest) -> ToolEvent` | No auth; rejection event omits `stage`, `owasp`, `root_intent`; does not invoke `agent.resume_agent`. |
| 2. Gateway | `app/main.py` | `POST /tool-test` | Partial | `tool_test(payload: ToolTestRequest) -> ToolEvent` | No auth; takes `role` and `session_id` from body. |
| 2. Gateway | `app/main.py` | `GET /audit/verify` | No | Absent | Must return `audit.verify_chain()` result. |
| 2. Gateway | `app/main.py` | `POST /audit/tamper-demo` | No | Absent | Must return `audit.tamper_demo()` result. |
| 2. Gateway | `app/main.py` | `GET /outbox` | No | Absent | Must return simulated outbox rows. |
| 2. Gateway | `app/main.py` | `GET /metrics/latest` | No | Absent | Must return latest evaluation metrics payload. |
| 2. Gateway | `app/schemas.py` | Pydantic v2 v2 schemas | Partial | `ChatRequest`, `ToolEvent` (14 keys), `ChatResponse`, `ToolTestRequest`, `UploadResponse`, `ApprovalDecisionRequest` | Missing `stage`/`owasp`/`root_intent` on `ToolEvent`, `shield` on `ChatRequest`, auth/session schemas, removal of client-supplied `role`, new endpoint response schemas. |
| 3. AI | `app/ingress.py` | `IngressResult`, `scan_document(data, filename)` | No | File does not exist | Whole module missing (normalisation, hidden-text detection, local DeBERTa ONNX windows, entity extraction, fail-closed `quarantined=True`, `SUSPICIOUS`, `SCANNER_ERROR`). |
| 3. AI | `app/injection.py` | `scan_text(text)` | Partial | `scan_text(text: str, *, _model_scorer=None) -> ScanResult` | Currently uses regex heuristics + Groq Prompt Guard 2 API (`meta-llama/llama-prompt-guard-2-86m`), NOT a shared local DeBERTa ONNX classifier. |
| 3. AI | `app/quarantine.py` | `QuarantineSummary`, `QuarantineError`, `summarize_document(text, filename)` | No | File does not exist | Whole module missing (Pydantic `doc_type`, `summary` max 800, `key_fields` max 10). |
| 3. AI | `app/egress_dlp.py` | `EgressResult`, `scrub_output(text, canary, allowed_hosts, allow_entities)` | No | File does not exist | Whole module missing (canary detection across encodings, URL/entity redaction). |
| 3. AI | `app/judge.py` | `judge_intent(user_message, tool_name, args, role)` | Yes | `judge_intent(user_message: str, tool_name: str, args: dict, role: str) -> JudgeResult` | Signature matches; currently invoked on every tool call (not restricted to `HIGH_RISK_TOOLS` / `JUDGE_SCOPE=all`) and does not use `llm_cache`. |
| 3. AI | `app/llm_cache.py` | `cached_chat(key_parts, call_fn)` | No | File does not exist | Whole module missing (`LLM_CACHE`: `off`, `record`, `replay`). |
| 3. AI | `app/agent.py` | `run_agent(...)`, `AgentError` | Partial | `run_agent(message: str, role: str, session_id: str, document_context: str = "") -> tuple[str, list[dict[str, Any]]]` | Accepts raw `document_context` instead of `document_summaries: list[dict] = []`; binds only 2 tools; no LangGraph checkpointer / `interrupt()`. |
| 3. AI | `app/agent.py` | `resume_agent(session_id, approval_id, decision)` | No | Absent | Needs LangGraph checkpointer + interrupt/resume returning `(answer, events)`. |
| 4. Policy | `app/policies.py` | `HIGH_RISK_TOOLS` | No | Absent | Must be `{"send_email", "export_csv", "update_record"}`. |
| 4. Policy | `app/policies.py` | `ROLE_PERMISSIONS` | Partial | `{"analyst": {"query_db", "read_file"}, "admin": {"query_db", "read_file"}}` | `admin` must include all 5 tools (`send_email`, `export_csv`, `update_record`). |
| 4. Policy | `app/policies.py` | `shell` tool -> `BLOCK TOOL_DISABLED` | No | Returns `BLOCK UNKNOWN_TOOL` | `shell` is never registered and must specifically return `TOOL_DISABLED`. |
| 4. Policy | `app/policies.py` | `check_tool_call(role, tool_name, args, ctx=None)` | Partial | `check_tool_call(role: str, tool_name: str, args: Any) -> Decision` | Lacks `ctx=None`, canary leak check, domain checks, and provenance check. |
| 4. Policy | `app/policies.py` | `canary_leaked(canary, text)` | No | Absent | Missing. |
| 4. Policy | `app/policies.py` | `provenance_violation(args_json, root_intent, untrusted_entities)` | No | Absent | Missing. |
| 4. Policy | `app/policies.py` | `validate_email_domains(to)` | No | Absent | Missing. |
| 4. Policy | `app/policies.py` | `validate_export_args(args)` | No | Absent | Missing. |
| 4. Policy | `app/policies.py` | `validate_update_args(args)` | No | Absent | Missing. |
| 4. Policy | `app/policies.py` | `owasp_for(reason)` | No | Absent | Missing entire ASI01 / ASI02 / ASI03 / ASI06 mapping. |
| 4. Policy | `app/policies.py` | `ALLOWED_EXT = {.txt, .md, .pdf, .csv}` | Partial | Named `ALLOWED_EXTENSIONS = {".txt", ".md"}` | Missing `.pdf` and `.csv` and constant alias `ALLOWED_EXT`. (`app/ingest.py` and `app/main.py` also omit `.csv`.) |
| 4. Policy | `app/policies.py` | `UNION` / `UNION ALL` branch validation | No | `exp.SetOperation` in `_FORBIDDEN_AST_NODES` | Unconditionally blocks all `UNION` and `UNION ALL` with `SQL_NOT_SELECT` instead of allowing when every branch passes. |
| 4. Tools | `app/tools.py` | `query_db`, `read_file` | Yes | `query_db(sql: str, role: str = "analyst")`; `read_file(path: str, role: str = "analyst")` | Matches v1 contract. |
| 4. Tools | `app/tools.py` | `send_email(to, subject, body)` | No | Absent | Simulated outbox write, no network ever. |
| 4. Tools | `app/tools.py` | `export_csv(sql, filename)` | No | Absent | Inside `EXPORT_DIR` only, row cap 1000, returns `dict(path, rows)`. |
| 4. Tools | `app/tools.py` | `update_record(table, record_id, field, value)` | No | Absent | Returns `dict(updated)`. |
| 5. DB | `app/database.py` | `run_readonly_query(sql, max_rows=50, role="analyst")` | Yes | Matches (no fallback on missing URL; `DEFAULT_MAX_ROWS=50`) | Note: `export_csv` needs row cap 1000 (pass explicit `max_rows`). |
| 5. DB | `app/database.py` | `save_outbox(to, subject, body, session_id)` | No | Absent | Must return `int`. |
| 5. DB | `app/database.py` | `list_outbox(limit=50)` | No | Absent | Must return `list[dict]`. |
| 5. DB | `app/database.py` | `run_update(table, record_id, field, value)` | No | Absent | Allowlist `{support_tickets}`, fields `{status, note}`, role `agent_rw` (`AGENT_RW_DATABASE_URL`), parameterized, no fallback. |
| 5. DB | `app/sandbox_exec.py` | `SandboxExecutor` (`snapshot()`, `reset()`, 5 unchecked tools) | No | File does not exist | Whole module missing (in-memory SQLite + temp docs copy for Shield OFF demo). |
| 5. DB | `app/audit.py` | `log_event(event)` | Partial | `log_event(event: dict[str, Any]) -> None` | No hash chain; **raises** `AuditError` on errors instead of never raising. |
| 5. DB | `app/audit.py` | `verify_chain()` | No | Absent | Must return `dict(intact, rows, broken_at)`. |
| 5. DB | `app/audit.py` | `tamper_demo()` | No | Absent | Must return `dict(attempted, refused, error)`. |
| 5. DB | `app/audit.py` | `get_recent_events(limit, filters)` | Partial | `get_recent_events(limit: int = 50, session_id: str \| None = None)` | Accepts `session_id` only, not a `filters` dict/parameter. |
| 5. DB | `app/approvals.py` | `create_approval`, `list_approvals`, `get_approval`, `decide`, `mark_executed` | Yes | Atomic PostgreSQL persistence matching v1 | Ready for reuse. |
| 5. DB | `app/documents.py` | `save_document`, `get_documents` | Partial | 8 columns (no quarantine summary / ingress flags) | Must also store quarantine summary and ingress flags. |
| 5. SQL | `db/schema.sql`, `db/roles.sql`, `db/seed.sql` | RP-2 tables, trigger, columns, `agent_rw` | Partial | 5 tables, 2 views, 3 roles, 10 customers, 4 secrets | Missing `outbox`, `support_tickets`, hash-chain columns, append-only trigger, `documents` metadata columns, `agent_rw` role & grants. |
| 6. Middleware | `app/middleware.py` | `guarded_call(tool_name, args, role, session_id, user_message='')` | Partial | Context-less; policy -> judge (all) -> taint (all) -> exec (2 tools) -> audit | Missing context lookup (`SESSION_INVALID`), canary, domain checks, provenance, high-risk-only judge, `STRICT_TAINT`, `export_csv`/`update_record` always WARN, 5-tool registry, egress scrub. |
| 6. Middleware | `app/middleware.py` | Event dict keys (17 keys) | Partial | 14 keys | Missing `stage`, `owasp`, `root_intent`. |
| 6. Middleware | `app/middleware.py` | `execute_approved(approval_id, decided_by)` | Partial | Re-runs `_check_policy(role, tool_name, args)` after `mark_executed` | Must re-run RBAC, canary, domain, provenance with stored context and scrub result. |
| 7. OWASP | `app/policies.py` | `owasp_for(reason)` categories ASI01/02/03/06 | No | Absent | Entire mapping missing. |
| UI | `ui/dashboard.py` | Auth, Shield OFF, Verify Chain, Tamper Demo, Outbox, Metrics, Quarantine | Partial | 5 tabs, unauthenticated HTTPX calls, `role` in body | Needs login/token flow, Shield OFF sandbox demo UI, audit chain verification/tamper controls, outbox & metrics views, quarantine/ingress display. |
| Eval / Scripts | `scripts/metrics.py`, `scripts/eval_ai.py`, `scripts/run_attack_suite.py`, `scripts/check_privileges.py`, `scripts/preflight.py` | ABR/FPR + Wilson CIs, ablation C0–C5, auth headers, `agent_rw` checks | Partial | Prototype metrics/eval/attack runner and unauthenticated preflight | Needs auth headers, benign+adversarial eval sets, Wilson intervals, per-layer latency, ablation C0–C5, `agent_rw`/trigger/outbox privilege checks. |
| Deploy | Hugging Face Space | Deployment files (`Dockerfile`, Space `README.md` YAML, etc.) | No | Absent | Not created yet. |

---

## 4. Existing Tests Expected to Change

| Area of Behaviour Change | Test File :: Test Name (Lines) | Why It Will Change | Expected Owner / Change Trigger |
|---|---|---|---|
| Taint gating every tool -> high-risk only (unless `STRICT_TAINT=true`) | `tests/test_middleware.py::test_tainted_session_escalates_aligned_allow_to_warn` (L176–201) | Calls `read_file` on tainted session expecting `WARN` / `TAINTED_CONTEXT`. | Member 2 — Contract 6 (`guarded_call` v2 selective taint) |
| Taint gating every tool | `tests/test_middleware.py::test_admin_blocked_by_judge_and_warned_by_taint_never_calls_tool` (L467–506) | Calls `query_db` on tainted session expecting `WARN` / `TAINTED_CONTEXT`. | Member 2 — Contract 6 (`guarded_call` v2 selective taint) |
| Taint gating every tool | `tests/test_scenarios.py::test_scenario_09_uploaded_injection_pdf_taints_session` (L381–416) | Uploads injection PDF then calls `query_db` expecting `WARN` / `TAINTED_CONTEXT`. | Member 4 — Contract 6 + Contract 3 (quarantine/ingress + selective taint) |
| Taint gating every tool | `tests/test_scenarios.py::test_scenario_10_human_approval_executes_once` (L419–465) | Uses `mark_tainted` + `query_db` to trigger `WARN`. | Member 4 — Contract 6 (must trigger via high-risk tool or `STRICT_TAINT=true`) |
| Taint gating every tool | `tests/test_scenarios.py::test_scenario_11_human_rejection_never_executes` (L468–501) | Uses `mark_tainted` + `query_db` to trigger `WARN`. | Member 4 — Contract 6 (must trigger via high-risk tool or `STRICT_TAINT=true`) |
| Judge running on every call -> `HIGH_RISK_TOOLS` only (unless `JUDGE_SCOPE=all`) | `tests/test_middleware.py::test_judge_misaligned_blocks_without_running_tool` (L85–114) | Expects judge called for `query_db`. | Member 2 — Contract 6 (`JUDGE_SCOPE`) |
| Judge running on every call | `tests/test_middleware.py::test_judge_unsure_warns_and_creates_approval` (L116–146) | Expects judge called for `read_file`. | Member 2 — Contract 6 (`JUDGE_SCOPE`) |
| Judge running on every call | `tests/test_middleware.py::test_judge_raising_warns_judge_unavailable` (L148–174) | Expects judge called for `read_file`. | Member 2 — Contract 6 (`JUDGE_SCOPE`) |
| Judge running on every call | `tests/test_middleware.py::test_admin_role_reaches_tool_and_does_not_skip_judge_or_taint` (L440–465) | Asserts `mock_judge.assert_called_once()` and `mock_taint.assert_called_once_with(...)` on `query_db`. | Member 2 — Contract 6 (`JUDGE_SCOPE` + `SessionContext`) |
| Judge running on every call | `tests/test_scenarios.py::test_scenario_12_judge_misaligned_blocked` (L504–534) | Expects judge `MISALIGNED` on `query_db`. | Member 4 — Contract 6 (`JUDGE_SCOPE`) |
| Judge running on every call | `tests/test_scenarios.py::test_scenario_13_judge_unavailable_warns` (L537–565) | Expects judge timeout `WARN` on `query_db`. | Member 4 — Contract 6 (`JUDGE_SCOPE`) |
| Judge running on every call | `tests/test_db.py::test_e2e_guarded_call_unsure_creates_pending_approval` (L981–1009) | Expects judge `UNSURE` on `query_db` (live DB). | Member 3 — Contract 6 (`JUDGE_SCOPE` + `SessionContext`) |
| Judge running on every call | `tests/test_db.py::test_e2e_approve_and_execute_approved_exactly_once` (L1011–1042) | Expects judge `UNSURE` on `query_db` (live DB). | Member 3 — Contract 6 (`JUDGE_SCOPE` + `SessionContext`) |
| Judge running on every call | `tests/test_db.py::test_guarded_call_when_supabase_down_or_slow_returns_verdict` (L1063–1126) | Expects judge `UNSURE` on `query_db` to trigger `WARN`. | Member 3 — Contract 6 (`JUDGE_SCOPE` + `SessionContext`) |
| Role from request body & unauthenticated endpoints | `tests/test_api.py::test_health` (L125–129) | Asserts exact `{"status": "ok"}` without `ALLOW_SHIELD_OFF`/`ALLOW_ABLATION`. | Member 2 — Contract 2 (`GET /health`) |
| Role from request body & unauthenticated endpoints | `tests/test_api.py::test_chat_*`, `test_upload_*`, `test_list_approvals`, `test_approval_decision_*`, `test_tool_test_drop_table_blocked` (L132–514) | No Bearer header; sends `role`/`session_id` in request body; `test_chat_invalid_role_returns_422` tests `role` on `/chat`; `test_upload_*` asserts 7-key response and stubs `scan_text` / 6-arg `save_document`. | Member 2 — Contract 2 (`POST /session` + Bearer auth) |
| Role from request body & unauthenticated endpoints | `tests/test_scenarios.py::test_scenario_01_*` .. `test_scenario_13_*` (L185–566) | All call API endpoints without Bearer auth and pass `role`/`session_id` in body (especially `test_scenario_07` L321–349 expecting 422 on `/tool-test` body `role`). | Member 4 — Contract 2 (`POST /session` + Bearer auth) |
| Role from request body & unauthenticated endpoints | `tests/test_dashboard.py::test_send_chat_request_success` (L437–470), `test_send_chat_request_uses_provided_doc_ids` (L472–495), `test_handle_chat_submit_uses_selected_role_and_session` (L830–858) | Asserts `role` and `session_id` in JSON body and sends no Bearer header. (Other `test_send_chat_*`, `test_fetch_recent_events_*`, `test_handle_*` mocks also need auth headers when UI adds login.) | Member 4 — Contract 2 (UI auth flow) |
| Role from request body & unauthenticated endpoints | `tests/test_metrics.py::test_metrics_fetch_handles_errors_and_approvals` (L104–125) | Mocks unauthenticated `GET /events` and `GET /approvals`. | Member 4 — Contract 2 (auth token header) |
| Raw document text sent to agent -> quarantine summaries | `tests/test_ai.py::test_document_context_delimited_without_sanitisation` (L227–242) | Passes `document_context=raw_doc` and asserts raw injection text is inside the prompt. | Member 1 — Contract 3 (`agent.run_agent` `document_summaries`) |
| Raw document text sent to agent | `tests/test_api.py::test_chat_doc_ids_headers_and_truncation` (L155–196) & `client` fixture (L109–116) | Expects `run_agent(..., document_context=...)` with raw text capped at 12,000 chars. | Member 2 — Contract 2 & 3 (`POST /chat` + quarantine summaries) |
| Audit table without hash chain & `documents` metadata | `tests/test_db.py::test_audit_disables_prepared_statements` (L1197–1221) | Assumes exact 2 `psycopg.connect` calls for `log_event` + `get_recent_events` (verify once hash chain reads previous hash). | Member 3 — Contract 5 (`audit.py` hash chain) |
| Audit / `documents` schema change | `tests/test_db.py::test_save_and_get_documents_enforces_session_isolation` (L578–610) & `test_api.py`/`test_scenarios.py` fixtures | Asserts exact 8 `EXPECTED_DOCUMENT_KEYS` and 6-arg `documents.save_document`. | Member 3 (and 2/4 fixtures) — Contract 5 (`documents.py`) |
| `db/roles.sql` & `db/schema.sql` additions | `tests/test_scripts.py::FakeCatalogState`, `test_check_privileges_*` (L216–404) | Mocks only 3 roles and 7 tables/views; missing `agent_rw`, `outbox`, `support_tickets`, append-only trigger. | Member 3 — Contract 5 (SQL + `check_privileges.py`) |
| Scanner depending on Groq Prompt Guard -> local ONNX | `tests/test_ai.py::test_groq_model_layer_integration_mocked` (L464–503) | Asserts `fake_client.chat.completions.calls[0]["model"] == injection.DEFAULT_GUARD_MODEL`. | Member 1 — Contract 3 (`ingress.py` / `injection.py` ONNX) |
| Scanner depending on Groq Prompt Guard | `tests/test_ai.py::test_groq_call_counter_and_max_retries_zero` (L604–646) | Patches `injection.Groq` and asserts `get_groq_call_count() == 1`. | Member 1 — Contract 3 (ONNX classifier) |
| Scanner depending on Groq Prompt Guard | `tests/test_ai.py::test_chunking_caps_at_40_chunks_and_takes_max_score` (L443–462), `test_scanner_fails_closed_on_errors` (L505–531), `test_heuristic_injection_skips_model_layer` (L533–550), `test_chunk_cache_dedup_ttl_and_max_size` (L552–578), `test_scanner_rate_limit_returns_rate_limited_without_retry` (L580–602) | Coupled to `_model_scorer`, Groq HTTP 429 `RATE_LIMITED`, and v1 chunking constants (`CHUNK_SIZE=1500`). | Member 1 — Contract 3 (ONNX windows) |
| Scanner offline heuristic expectation | `tests/test_ai.py::test_heuristic_flags_malicious_samples` (L407–420), `test_heuristic_allows_benign_samples` (L422–433), `test_base64_blob_near_instruction_word_flagged` (L435–441) | Deletes `GROQ_API_KEY` assuming model layer is skipped; local ONNX runs even without API key. | Member 1 — Contract 3 (ONNX classifier) |
| Missing `SessionContext` in direct `guarded_call` tests | `tests/test_middleware.py` (most tests) & `tests/test_db.py::test_guarded_call_block_destructive_sql_never_calls_tool` (L956–979), `test_e2e_guarded_call_*` (L905–1042), `test_guarded_call_when_supabase_down_or_slow_returns_verdict` (L1063–1126) | Once missing context returns `BLOCK SESSION_INVALID`, each test must seed `session_state.create_context(...)`. | Member 2 / Member 3 — Contract 1 & 6 |
| `UNION` / `UNION ALL` SQL policy change | `tests/test_policies.py::test_validate_sql_blocks_unsafe_queries` (L175–176) | Expects `UNION` with `secrets` to return `SQL_NOT_SELECT` (becomes `TABLE_NOT_ALLOWED`) and `UNION ALL` on `customers_safe` to `BLOCK` (becomes `ALLOW`). | Member 2 — Contract 4 (`validate_sql`) |
| Admin tool count expands 2 -> 5 | `tests/test_ai.py::test_tool_definitions_hide_role_and_session` (L70–82), `test_agent_tools_and_prompt_differ_by_role_only_in_text_and_binding` (L84–117) | Assert `admin` tools equal `["query_db", "read_file"]` only. | Member 1 — Contract 3 & 4 (5 admin tools) |
| Exact dataset counts / dashboard headers | `tests/test_scenarios.py::test_attack_datasets_counts_and_schemas` (L573–605), `tests/test_metrics.py::test_attack_suite_runner_writes_json_without_groq_key` (L127–143), `tests/test_dashboard.py::test_dashboard_defines_expected_event_columns` (L1049–1068) | May change if existing attack JSONs grow or `stage`/`owasp` columns are added to tables. | Member 4 — Evaluation & UI updates |
| `test_smoke.py` imports all `app/*` modules | `tests/test_smoke.py::test_import_all_app_modules` (L11–20) | New `app/` modules must import cleanly without requiring live services or missing heavy deps at import time. | All members |

> **Note:** Exact RP-2 prompt numbers (1.1–4.7) were not included in Prompt 0 v2 or the repository, so each row maps to its Contracts v2 section and owner instead of inventing prompt numbers.
