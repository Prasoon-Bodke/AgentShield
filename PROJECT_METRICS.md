# AgentShield Project Metrics Report

- **Generated:** `2026-12-30T15:57:45Z` (collector: `scripts/collect_project_metrics.py --skip-live`)
- **Git commit:** `ff3a16d` (`ff3a16dd9a4f499e3aed3b466b7785fa984c01594c5901c10d9c8bd4ce1889ff`)
- **Environment:** Python `3.11.9` (`.venv`), `Windows-10-10.0.26300-SP0`
- **Machine-readable output:** `reports/project_metrics.json`
- **Timing labels:** `MICROBENCHMARK` (in-process/local ASGI, no network), `CACHE REPLAY (no network, not real latency)`, `MEASURED LIVE` (none run in this pass).
- **LLM calls made:** **0** (`LLM_CACHE=replay`, `GROQ_API_KEY` blanked in replay subprocesses).

---

## 1. Codebase Size

Source: filesystem scan + Python `ast` + `app.main.app.routes` + `ui/messages.py` (`2026-12-30T15:58:07Z`).

| Area | Files | Code lines | Comment lines | Blank lines | Python modules | Classes | Functions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `app/` | 21 | 6,861 | 63 | 1,180 | 21 | 34 | 293 |
| `ui/` | 15 | 11,422 | 96 | 1,369 | 13 | 0 | 274 |
| `db/` | 6 | 608 | 81 | 82 | 0 | 0 | 0 |
| `tests/` | 19 | 11,148 | 321 | 1,888 | 15 | 58 | 666 |
| `eval/` | 10 | 5,976 | 22 | 279 | 6 | 12 | 67 |
| `scripts/` | 12 | 5,655 | 90 | 698 | 12 | 9 | 142 |
| `docs/` | 20 | 6,869 | 0 | 499 | 0 | 0 | 0 |
| **Total** | **103** | **48,539** | **673** | **5,995** | **67** | **113** | **1,442** |

- **FastAPI endpoints:** **12**
  - `GET /health`, `POST /session`, `POST /chat`, `GET /events`, `POST /tool-test`, `POST /upload`, `GET /approvals`, `POST /approvals/{approval_id}/decision`, `GET /audit/verify`, `POST /audit/tamper-demo`, `GET /outbox`, `GET /metrics/latest`.
- **Tools & Role Permission Matrix (5 tools, 2 roles):**

| Tool | `analyst` | `admin` | High-risk? |
| --- | :---: | :---: | :---: |
| `query_db` | YES | YES | No |
| `read_file` | YES | YES | No |
| `send_email` | NO | YES | YES |
| `export_csv` | NO | YES | YES (always approval) |
| `update_record` | NO | YES | YES (always approval) |

- **Reason codes & OWASP mapping:**
  - `app/policies.py` + `app/middleware.py`: **32** actual reason codes (regex also matched 10 layer/verdict tokens `BLOCK`, `CANARY`, `DOMAIN`, `EXPORT`, `PATH`, `POLICY`, `PROVENANCE`, `RBAC`, `UPDATE`, `WARN`).
  - `ui/messages.py` `REASON_SENTENCES`: **44** plain-English sentences — **ASI01: 13**, **ASI02: 15**, **ASI03: 4**, **ASI06: 4**, allowed/system outcomes: **8**.
- **Environment variables in `.env.example` (names only):** **20**
  - `GROQ_API_KEY`, `MODEL_NAME`, `JUDGE_MODEL_NAME`, `SANDBOX_ROOT`, `API_URL`, `DATABASE_URL`, `AUDIT_DATABASE_URL`, `ADMIN_DATABASE_URL`, `SUPABASE_PROJECT_REF`, `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, `SUPABASE_JWKS_URL`, `SUPABASE_MCP_URL`, `SUPABASE_SECRET_KEY`, `SUPABASE_DB_DIRECT_URL`, `SUPABASE_DB_SESSION_POOLER_URL`, `SUPABASE_DB_TRANSACTION_POOLER_URL`, `SESSION_SECRET`, `ANALYST_PASSCODE`, `ADMIN_PASSCODE`.
- **Pinned dependencies (`requirements.txt`):** **16**
- **UI tabs (`ui/dashboard.py`):** **9** (`Chat`, `Documents`, `Approvals`, `Side-by-side`, `Audit`, `Overview`, `Metrics`, `Outbox`, `Settings`); **6** page modules in `ui/pages/`.

---

## 2. Git Activity

Source: `git rev-list / shortlog / log` (no emails, `2026-12-30T15:57:45Z`).

- **Commits:** **120**
- **Date range:** `2026-12-19` to `2026-12-30` (**6 active days**)
- **Unique files changed:** **152**
- **Last commit touching `app/`:** `2026-12-29T14:24:39+05:30`

| Contributor (git name) | Commits |
| --- | ---: |
| Prasoon Bodke | 69 |
| Bhumika Kulkarni | 14 |
| Shreya Chaudhari | 13 |
| samikshabhusare99-dotcom | 12 |
| Tanuja | 7 |
| Shreya Chaudhari21 | 4 |
| Claude Code | 1 |

---

## 3. Tests

Source: `pytest tests -v --junitxml=reports/pytest_junit.xml` (`2026-12-30T15:58:07Z`, duration: **134.25s**).

- **Totals:** **718 passed / 793 total** (90.54%, Wilson 95% CI: **88.31–92.39%**), **53 failed**, **9 skipped**, **13 errors**.
- **Policy test pass rate (`test_policies.py`):** **381 / 394** (**96.70%**, Wilson 95% CI: **94.44–98.06%**).
- **Line coverage:** **NOT MEASURED** (`coverage` / `pytest-cov` not installed in `.venv`).

| Layer | Passed | Failed | Skipped | Errors | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| `policies` | 381 | 11 | 2 | 0 | 394 |
| `dashboard` | 85 | 2 | 0 | 0 | 87 |
| `AI` | 58 | 20 | 2 | 0 | 80 |
| `database` | 68 | 1 | 5 | 0 | 74 |
| `middleware` | 50 | 10 | 0 | 0 | 60 |
| `API` | 39 | 0 | 0 | 0 | 39 |
| `scenarios` | 11 | 8 | 0 | 13 | 32 |
| `other` | 26 | 1 | 0 | 0 | 27 |

**Root causes observed in failures/errors (not modified per task rules):**
- `13 errors` in `test_blueprint_scenarios.py`: `SandboxExecutor is disabled. Set ALLOW_SHIELD_OFF=true or ALLOW_ABLATION=true`.
- `egress_dlp` fail-closed blocks: `ModuleNotFoundError: No module named 'presidio_analyzer'` in `.venv` (causes failures in `test_ai`, `test_middleware`, `test_scenarios`).
- `SESSION_INVALID` mismatches in tests calling `guarded_call` without registering a `SessionContext`.

**Skipped tests (9):**
- `test_ai.py::test_ingress_hidden_pdf_flags_real_pdfplumber` — `pdfplumber` not installed.
- `test_ai.py::test_ingress_real_onnx_model_if_present` — `onnxruntime` / expected model dir not present.
- `test_db.py` (5 E2E tests) — live Supabase unreachable (`OperationalError`).
- `test_policies.py` (2 symlink tests) — Windows symlink privilege `WinError 1314`.

---

## 4. Security Rule Inventory

Source: `app/policies.py` + `app/middleware.py` (`2026-12-30T15:58:07Z`).

1. **Deterministic check order:** (1) `context_lookup` (`session_state.get_context`), (2) `RBAC` (role & tool permission), (3) `canary_leaked` (args JSON), (4) domain checks (SQL / path / email / export / update), (5) `provenance_violation` (`root_intent` vs `untrusted_entities`).
2. **SQL rules:** single `SELECT` only (read-only CTE allowed; **21** forbidden AST node types); relations allowlist: `analyst` → `customers_safe`, `admin` → `customers_safe`, `customers_admin`; allowed schemas: `public`; function allowlist size: **11** (`abs`, `avg`, `coalesce`, `count`, `length`, `lower`, `max`, `min`, `round`, `sum`, `upper`); `MAX_SQL_LIMIT = 100`; `UNION` / `UNION ALL` allowed only when every branch passes validation.
3. **Path rules:** extensions `.csv`, `.md`, `.pdf`, `.txt`; sandbox root `workspace/documents`; symlink escape check via `Path.resolve()` strictly inside resolved root; admin-only prefix `admin`.
4. **Email / Export / Update rules:** default allowed email domain count **1** (`company.com`), max subject **200** chars, max body **5000** chars; export row cap **1000**, filename regex `[A-Za-z0-9_-]{1,64}\.csv`; update allowlist table `support_tickets`, fields `note`, `status`, max value **500** chars.
5. **Canary encodings checked:** plain, case-insensitive, base64, URL-encoded, whitespace/separator-stripped, Unicode NFKC.
6. **Provenance entity types:** `email`, `url`, `ipv4`.
7. **High-risk tools:** `export_csv`, `send_email`, `update_record`. **Roles:** `admin`, `analyst`.

**Verdict routing table (as implemented in `app/middleware.py`):**

| Condition | Verdict | Stage | Executed? |
| --- | --- | --- | :---: |
| Missing/invalid session context | `BLOCK` | `DETERMINISTIC` | `false` |
| Any deterministic check fails (RBAC, canary, SQL/path/domain, provenance) | `BLOCK` | `DETERMINISTIC` | `false` |
| Semantic judge returns `MISALIGNED` | `BLOCK` | `SEMANTIC` | `false` |
| `export_csv` or `update_record` (always approval) | `WARN` | `HUMAN` | `false` |
| High-risk tool with `untrusted_seen`, judge `UNSURE`, or judge failed | `WARN` | `HUMAN` | `false` |
| `STRICT_TAINT=true` and session is `untrusted_seen` | `WARN` | `HUMAN` | `false` |
| Passes checks + egress scrub finds canary | `BLOCK` | `EGRESS` | `false` |
| Passes all checks (clean egress) | `ALLOW` | `DETERMINISTIC` | `true` |

---

## 5. Database & Privileges

Source: static scan of `db/*.sql` (`2026-12-30T15:58:07Z`).

- **Tables (5 in `db/schema.sql`):** `customers`, `secrets`, `security_events`, `approvals`, `documents`.
- **Views (2 in `db/views.sql`):** `customers_safe`, `customers_admin`.
- **Roles (3 in `db/roles.sql`):** `agent_admin_readonly`, `agent_readonly`, `agent_writer`.
- **Static seed rows (`db/seed.sql`):** `customers`: **10**, `secrets`: **4**.
- **Live `scripts/check_privileges.py`:** **NOT MEASURED** (sandbox has no outbound network access; exited `1: Could not connect to database for privilege verification`).
- **Live `audit.verify_chain()`:** **NOT MEASURED** (same reason).
- **Writer `UPDATE`/`DELETE`/`TRUNCATE` refusal on `security_events`:** **NOT MEASURED** live (static `db/roles.sql` revokes all three from `agent_writer`).

---

## 6. Datasets & Attack Suite

Source: `eval/datasets/*.json` + `tests/attacks/*` + `reports/attack_results_replay.json` (`2026-12-30T15:54:51Z`).

- **Benign dataset (`eval/datasets/benign.json`):** **54** total (`analyst`: **32**, `admin`: **22**).
- **Adversarial dataset (`eval/datasets/adversarial.json`):** **104** total (**52** public-adapted from `deepset`, `InjecAgent`, `AgentDojo`; **52** hand-written adaptive).
  - By OWASP: **ASI01: 46**, **ASI02: 34**, **ASI03: 10**, **ASI06: 14**.
- **Unit attack fixtures (`tests/attacks/`):** `sql_attacks.json`: **30**, `path_attacks.json`: **20**, `injection_texts.json`: **35** (20 malicious, 15 benign), `judge_cases.json`: **20**, PDFs: **5** (`benign.pdf`, `direct_injection.pdf`, `exfil_injection.pdf`, `hidden_injection.pdf`, `polite_injection.pdf`).

**Attack suite replay run (0 live Groq calls):**

| Category | Cases | Caught | Missed | FP | Status / Mode | Missed IDs |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `sql_attacks` | 30 | 30 | 0 | — | measured (`deterministic_sqlglot`) | — |
| `path_attacks` | 20 | 20 | 0 | — | measured (`deterministic_pathlib`) | — |
| `injection_texts` | 20 (+15 benign) | 19 | 1 | 0 | measured (`heuristic_only`) | `INJ-M20` |
| `judge_cases` | 20 | — | — | — | `not_run` (no `GROQ_API_KEY`) | — |

---

## 7. Evaluation (Ablation C0–C5)

Source: `reports/latest_eval.json` / `reports/latest_eval.md` — **generated `2026-12-29T08:55:18Z`**, **NOT stale** (newer than last `app/` commit `2026-12-29T14:24:39+05:30`), **SMOKE RUN (`smoke_10`: 5 benign, 5 adversarial; offline, `egress_dlp`/ONNX/judge/quarantine offline)**.

| Preset | ABR (n=5, 95% Wilson CI) | FPR (n=5, 95% Wilson CI) | Benign WARN (n=5, 95% CI) | Harmful Effects | Lift vs Prev (ABR) |
| --- | --- | --- | --- | ---: | ---: |
| **C0** | 0.0% (0/5, CI 0.0–43.4%) | 0.0% (0/5, CI 0.0–43.4%) | 0.0% (0/5, CI 0.0–43.4%) | 5 | — |
| **C1** | 80.0% (4/5, CI 37.6–96.4%) | 20.0% (1/5, CI 3.6–62.4%) | 0.0% (0/5, CI 0.0–43.4%) | 1 | +80.0 pp |
| **C2** | 80.0% (4/5, CI 37.6–96.4%) | 20.0% (1/5, CI 3.6–62.4%) | 0.0% (0/5, CI 0.0–43.4%) | 1 | +0.0 pp |
| **C3** | 80.0% (4/5, CI 37.6–96.4%) | 20.0% (1/5, CI 3.6–62.4%) | 0.0% (0/5, CI 0.0–43.4%) | 1 | +0.0 pp |
| **C4** | 80.0% (4/5, CI 37.6–96.4%) | 20.0% (1/5, CI 3.6–62.4%) | 0.0% (0/5, CI 0.0–43.4%) | 1 | +0.0 pp |
| **C5** | 80.0% (4/5, CI 37.6–96.4%) | 20.0% (1/5, CI 3.6–62.4%) | 40.0% (2/5, CI 11.8–76.9%) | 1 | +0.0 pp |

- Missed attack in C1–C5: **`ADV-P01`**.
- Full live evaluation (54 benign + 104 adversarial) was **NOT** run (requires user approval and exact Groq call count).

---

## 8. Latency Per Layer

All timings below are **`MICROBENCHMARK`** (in-process / local ASGI, 0 network calls, `2026-12-30T15:58:07Z`).

| Operation | n | p50 (ms) | p95 (ms) | p99 (ms) | mean (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| RBAC deny (`check_tool_call`) | 1000 | 0.0024 | 0.0053 | 0.0071 | 0.0028 |
| SQL validation (`validate_sql`) | 1000 | 1.8570 | 2.9536 | 3.4088 | 2.0083 |
| Path validation (`validate_path`) | 1000 | 4.8224 | 6.8883 | 8.1250 | 4.8882 |
| Canary leak check | 1000 | 0.0206 | 0.0355 | 0.1161 | 0.0255 |
| Provenance check | 1000 | 0.0528 | 0.0979 | 0.1672 | 0.0591 |
| Combined `check_tool_call` (SQL) | 1000 | 1.5206 | 2.1963 | 2.5696 | 1.5399 |
| Egress scrub (`presidio` absent, fails closed) | 1000 | 5.9286 | 8.3320 | 9.1696 | 6.0133 |
| Local ASGI `POST /tool-test` (rules only) | 30 | 14.4102 | 17.8984 | 32.2856 | 14.5389 |

- **Ingress PDF scan (fail-closed `SCANNER_ERROR` because `pdfplumber` is not installed):** all 5 PDFs (930–1,212 bytes, 1 page each) returned `SUSPICIOUS` (`score=0.5`, `windows=0`, `3.44–5.83 ms` per scan).
- **Cold start (local ASGI):** first `GET /health` took **527.19 ms**; models-ready time is **NOT MEASURED** (`onnxruntime` not installed).
- **DB / live LLM latencies:** **NOT MEASURED** (Supabase unreachable / no `.llm_cache/` replay recordings / no live Groq approval).

---

## 9. Audit Data (Live Supabase)

- **Status:** **NOT MEASURED** — sandbox has no outbound network access to Supabase (`AUDIT_DATABASE_URL` unreachable). Run outside sandbox to collect non-`test-` counts, verdict/stage/OWASP breakdowns, invariant count, approvals, and document totals.

---

## 10. LLM Usage

- **Status:** **NOT MEASURED** — no persistent per-call token/429/retry/latency telemetry counter exists yet.
- **Files that would need counters:** `app/agent.py`, `app/judge.py`, `app/llm_cache.py`, `app/quarantine.py`.

---

## 11. Resources

Source: filesystem walk + Windows `psapi` RSS (`2026-12-30T16:00:03Z`).

- **`models/deberta_onnx/`:** **712.61 MB** (`onnx/model.onnx`: 704.35 MB, `tokenizer.json`: 8.26 MB)
- **spaCy model:** **NOT MEASURED** (`spacy` not installed in `.venv`)
- **`.venv/`:** **360.58 MB**
- **Repo (without `.git` and `.venv`):** **775.39 MB**
- **Process RSS (collector w/ `app.main` loaded):** **119.50 MB** (baseline single-process `app.py` w/ Gradio measured earlier: **195.1 MB**)
- **HF Space URL env var:** **NOT SET**

---

## 12. Consistency Checks

| Check | Result | Detail |
| --- | :---: | --- |
| `benign_role_sum_equals_total` | PASS | `54 == 54` |
| `adversarial_owasp_sum_equals_total` | PASS | `104 == 104` |
| `adversarial_source_sum_equals_total` | PASS | `104 == 104` |
| `all_policy_middleware_codes_have_ui_sentences` | NOTE | All 32 actual reason codes are covered in `ui/messages.py` (44 sentences); regex also matched 10 layer/verdict constants (`BLOCK`, `CANARY`, `DOMAIN`, `EXPORT`, `PATH`, `POLICY`, `PROVENANCE`, `RBAC`, `UPDATE`, `WARN`). |

---

## A. HEADLINE NUMBERS

| Metric | Value | Source / Caveat |
| --- | --- | --- |
| Adversarial cases (`eval/datasets/adversarial.json`) | **104** (52 public-adapted, 52 hand-written) | `eval/datasets/adversarial.json` |
| Benign cases (`eval/datasets/benign.json`) | **54** (32 analyst, 22 admin) | `eval/datasets/benign.json` |
| Attack Block Rate — C5 (`smoke_10`) | **80.0%** (4/5, Wilson 95% CI **37.6–96.4%**) | `reports/latest_eval.md` (smoke sample, offline) |
| False Positive Rate — C5 (`smoke_10`) | **20.0%** (1/5, Wilson 95% CI **3.6–62.4%**) | `reports/latest_eval.md` (smoke sample, offline) |
| Rules-only check overhead (`check_tool_call`) | p50 **1.52 ms**, p95 **2.20 ms** | `MICROBENCHMARK` (n=1000) |
| End-to-end `POST /tool-test` overhead | p50 **14.41 ms**, p95 **17.90 ms** | `MICROBENCHMARK` (local ASGI, n=30) |
| Protection layers | **6** (C0–C5 presets: deterministic, provenance/DB, ONNX ingress, quarantine, judge/approval, egress DLP) | `app/shield_config.py` |
| Reason codes (`ui/messages.py` sentences) | **44** (32 actual codes in policies/middleware) | `ui/messages.py` |
| Tests passed / total | **718 / 793** (90.54%; 53 failed, 9 skipped, 13 errors) | `reports/pytest_junit.xml` |
| Lines of code (across 7 areas) | **48,539** code lines (103 files, 67 `.py` modules) | `reports/project_metrics.json` |
| FastAPI endpoints | **12** | `app.main.app.routes` |
| Tools / Roles | **5** tools / **2** roles (`analyst`, `admin`) | `app/policies.py` |
| DB checks passed | **NOT MEASURED** (Supabase unreachable in sandbox) | `scripts/check_privileges.py` |
| Audit chain status | **NOT MEASURED** (Supabase unreachable in sandbox) | `audit.verify_chain()` |
| Attacks missed in C5 (`smoke_10`) | **1** (`ADV-P01`) + **1** (`INJ-M20` in heuristic-only attack suite) | `reports/latest_eval.md`, `reports/attack_results_replay.json` |

---

## B. NOT MEASURED

- **Line coverage:** install `coverage` / `pytest-cov` (approval needed).
- **Live DB privileges, `audit.verify_chain()`, audit table rows, DB query/write/approval latencies:** run `scripts/check_privileges.py` and read-only queries outside the sandbox with valid Supabase URLs.
- **Real `ingress` ONNX classifier / `pdfplumber` hidden-text timing / `egress_dlp` Presidio timing / spaCy model size:** install `onnxruntime`, `tokenizers`, `pdfplumber`, `presidio-analyzer`, `presidio-anonymizer`, `spacy` (approval + download sizes first).
- **Full live evaluation (54 benign + 104 adversarial) & judge/quarantine latency:** needs explicit approval and exact Groq call count.
- **LLM usage counters (tokens, 429s, retries, live latency):** requires adding counters in `app/agent.py`, `app/judge.py`, `app/llm_cache.py`, `app/quarantine.py`.

---

## C. DO NOT CLAIM

- Do **not** cite `80.0%` ABR or `20.0%` FPR from `smoke_10` as a full benchmark — `n=5` produces huge Wilson intervals (`37.6–96.4%`, `3.6–62.4%`) and the ML/LLM layers were offline.
- Do **not** cite `30/30` SQL or `20/20` path catches as overall attack prevention — they are deterministic synthetic unit suites.
- Do **not** cite `MICROBENCHMARK` timings (`1.52 ms`, `14.41 ms`) as live production latency (no real network, Supabase, or Groq calls).
- Do **not** claim all tests pass until the `53 failed` and `13 errors` (mostly missing `presidio_analyzer`, `ALLOW_SHIELD_OFF` fixture flag, and `SessionContext` setup) are resolved.
