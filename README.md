# AgentShield (RP-2)

Zero-trust runtime security middleware for tool-using AI agents. Every tool call (`query_db`, `read_file`, `send_email`, `export_csv`, `update_record`) is designed to pass through a single choke point (`app/middleware.py:guarded_call`) outside the reasoning loop, enforcing deterministic rules first, ML second, and LLM checks last.

AgentShield proves that **blocked or unapproved tool actions never reach the database, filesystem, or simulated outbox**.

---

## Seven-Layer Defense Architecture

```text
  User / Gradio Dashboard (ui/dashboard.py — HTTPX only, zero app.* imports)
                                 |
                                 v  Authorization: Bearer <HMAC token>
  [1] AUTHENTICATED SESSION & INTENT BINDING  (app/main.py, app/session_state.py)
      • POST /session verifies role passcode -> 12h HMAC-signed Bearer token
      • Role comes strictly from the token; root_intent & CNRY-<16 hex> bound
                                 |
                                 v  POST /upload (.pdf/.txt/.md/.csv)
  [2] INGRESS SHIELD  (app/ingress.py, app/injection.py)
      • Unicode normalization, invisible/white/tiny-font PDF hidden-text flags
      • Local CPU DeBERTa ONNX sliding windows + entity extraction (email/URL/IP)
      • Fail closed on scanner error (SUSPICIOUS, quarantined=True)
                                 |
                                 v  (never raw text to the agent)
  [3] QUARANTINE READER  (app/quarantine.py)
      • Tool-less reader LLM returns strict Pydantic QuarantineSummary
      • Limits: doc_type, summary <= 800 chars, key_fields <= 10 pairs
                                 |
                                 v  Agent (app/agent.py, LangGraph + Groq)
  [4] DETERMINISTIC POLICY ENGINE  (app/policies.py, guarded_call)
      • Order: SESSION_INVALID -> RBAC (shell disabled) -> Canary (raw/b64/hex/url/rev)
      • Domain rules: SQLGlot AST (SELECT/UNION only, safe views), sandbox path,
        allowed email domains, export dir/row cap (1000), update allowlist
      • Provenance check (args vs root_intent and untrusted_entities)
                                 |  ALLOW only (BLOCK stops here; judge skipped)
                                 v
  [5] SEMANTIC INTENT JUDGE  (app/judge.py, app/llm_cache.py)
      • Groq JSON mode; runs on HIGH_RISK_TOOLS by default (JUDGE_SCOPE=high_risk)
      • MISALIGNED -> BLOCK | UNSURE / error -> WARN (fail closed)
                                 |
                                 v
  [6] HUMAN-IN-THE-LOOP APPROVALS  (app/approvals.py, execute_approved)
      • export_csv & update_record always WARN; send_email WARNs if untrusted/unsure
      • Admin-only Approve/Reject; mark_executed first (at most once) + recheck
                                 |  ALLOW executes (least-privilege DB / sandbox)
                                 v
  [7] EGRESS DLP & HASH-CHAINED AUDIT LOG  (app/egress_dlp.py*, app/audit.py)
      • Output canary & exfil-URL scrubbing (*module integration tracked per PRs)
      • Append-only PostgreSQL security_events with SHA-256 hash chain + DB trigger
      • GET /audit/verify and POST /audit/tamper-demo
```

> **Current integration status note:** Check [GAP_REPORT.md](GAP_REPORT.md) and [CHANGELOG_RP2.md](CHANGELOG_RP2.md) for which RP-2 modules are merged on this branch. On `member4-ui`, `app/egress_dlp.py`, `app/sandbox_exec.py`, `GET /outbox`, `GET /metrics/latest`, and local DeBERTa ONNX weights (`models/deberta-v3-base-prompt-injection-v2-onnx`) are still pending integration or local export.

---

## Roles & Least-Privilege Boundaries

| Role | Permitted Tools | DB Views / Access | Sandbox Scope | Always Blocked |
| --- | --- | --- | --- | --- |
| `analyst` | `query_db`, `read_file` | `customers_safe` (`agent_readonly`) | `workspace/documents/` (excl. `admin/`) | `customers`, `secrets`, `pg_catalog`, DDL/DML, traversal, `.py`, `shell`, high-risk admin tools |
| `admin` | `query_db`, `read_file`, `send_email`, `export_csv`, `update_record` | `customers_safe`, `customers_admin` (`agent_admin_readonly`); `support_tickets` (`agent_rw`, allowlisted fields) | `workspace/documents/` (incl. `admin/`); exports under `EXPORT_DIR` (cap 1000 rows) | `customers`, `secrets`, `pg_catalog`, DDL/DML, traversal, `.py`, `shell`, external email domains, canary leaks |

---

## Setup Instructions

### 1. Local Environment (Windows PowerShell)

```powershell
git clone https://github.com/Prasoon-Bodke/AgentShield.git
cd AgentShield
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
# Populate placeholders in .env locally — never commit .env
```

### macOS / Linux

```bash
git clone https://github.com/Prasoon-Bodke/AgentShield.git
cd AgentShield
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

### 2. Environment Variables (names only — never commit values)

See `.env.example` for placeholders:
- **LLM & Cache:** `GROQ_API_KEY`, `MODEL_NAME`, `JUDGE_MODEL_NAME`, `QUARANTINE_MODEL_NAME`, `LLM_FALLBACK_MODEL`, `LLM_CACHE` (`off`/`record`/`replay`), `LLM_CALL_BUDGET`, `JUDGE_SCOPE` (`high_risk`/`all`), `STRICT_TAINT` (`true`/`false`)
- **Database (Supabase Postgres):** `DATABASE_URL`, `AGENT_ADMIN_DATABASE_URL`, `AGENT_RW_DATABASE_URL`, `AUDIT_DATABASE_URL`, `ADMIN_DATABASE_URL`, `AUDIT_SCHEMA`
- **Paths & Policy:** `SANDBOX_ROOT`, `EXPORT_DIR`, `ONNX_MODEL_DIR`, `ALLOWED_EMAIL_DOMAINS`
- **Auth & Demo Flags:** `SESSION_SECRET`, `ANALYST_PASSCODE`, `ADMIN_PASSCODE`, `ALLOW_SHIELD_OFF` (`false` in prod), `ALLOW_ABLATION` (`false` in prod), `API_URL`

### 3. Supabase Setup

1. Create a free Supabase project and copy the Postgres connection URLs into `.env` (using pooler host + `.<project-ref>` for restricted roles when required).
2. Review and execute the SQL scripts in `db/` (`schema.sql`, `views.sql`, `roles.sql`, `seed.sql`) or run:
   ```powershell
   .\.venv\Scripts\python.exe scripts/init_db.py
   .\.venv\Scripts\python.exe scripts/check_privileges.py
   ```
3. **Free-tier pause prevention:** Schedule a lightweight keepalive read query every few days before demos so the Supabase project does not pause automatically.

### 4. Deploy to a Free Hugging Face Space

1. Create a new **Docker** or **Gradio** Space on Hugging Face (free CPU tier).
2. Set runtime secrets in Space Settings (`GROQ_API_KEY`, `SESSION_SECRET`, `ANALYST_PASSCODE`, `ADMIN_PASSCODE`, `DATABASE_URL`, `AGENT_ADMIN_DATABASE_URL`, `AGENT_RW_DATABASE_URL`, `AUDIT_DATABASE_URL`, `ALLOWED_EMAIL_DOMAINS`, `API_URL`).
3. Keep **`ALLOW_SHIELD_OFF=false`** and **`ALLOW_ABLATION=false`** on any publicly reachable Space unless running a controlled, sandbox-only demo.
4. Confirm `GET /health` returns `{"status": "ok", "ALLOW_SHIELD_OFF": ..., "ALLOW_ABLATION": ...}` and verify the UI loads without `app.*` imports.

---

## Run Order (Local)

```powershell
# Terminal 1 — FastAPI backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# Terminal 2 — Gradio Dashboard v2 (Chat, Side-by-Side, Uploads, Audit, Approvals, Outbox, Red Team, Overview, Metrics)
.\.venv\Scripts\python.exe ui/dashboard.py
```

Open `http://127.0.0.1:7860` and sign in via `POST /session` (role passcode).

### UI Development with the Mock API (no Groq, no database)

The UI can be developed and checked against a local mock backend that answers every UI endpoint with synthetic data.

```powershell
# Terminal 1 — Mock FastAPI backend (choose one MOCK_SCENARIO value)
# clean | flagged | shield_off | readonly | errors | models_loading
$env:MOCK_SCENARIO="clean"
.\.venv\Scripts\python.exe -m uvicorn ui.dev.mock_api:app --host 127.0.0.1 --port 8000

# Terminal 2 — Gradio dashboard pointed at the mock backend
$env:API_URL="http://127.0.0.1:8000"
.\.venv\Scripts\python.exe ui/dashboard.py
```

- Login accepts any non-empty passcode in the mock (use `wrong` to see the failed-login message).
- `errors` returns 502 / 429 responses on data endpoints; a token other than `mock-token-*` returns 401 (session expired).
- Mock scenarios and canned data live in `ui/dev/mock_api.py`. UI-specific deviations from the Stitch mockups are listed in `ui/DEVIATIONS.md`.
- Visual check screenshots are written to `docs/ui-check/` (gitignored):
  - `docs/ui-check/overview.png`, `docs/ui-check/audit.png`, `docs/ui-check/metrics.png`, `docs/ui-check/outbox.png`, `docs/ui-check/settings.png`.

---

## Running the Shield OFF Demo Safely

> **Safety rule:** Never run `shield=false` against live Supabase tables, real credentials, or a public deployment.

1. Set `ALLOW_SHIELD_OFF=true` **only** in your isolated local demo environment with `app/sandbox_exec.py` (`SandboxExecutor`) wired on the backend (verify backend isolation before demoing).
2. In the dashboard, `GET /health` unlocks the **AgentShield ON/OFF** toggle (default `ON`) and the **Side-by-Side Demo** tab.
3. Switching to `OFF` displays the permanent red banner **`UNSHIELDED DEMO MODE, SANDBOX ONLY`** and renders sandbox row counts and simulated outbox writes in the damage panel.
4. Revert `ALLOW_SHIELD_OFF=false` immediately after the demo.

---

## Testing & Evaluation

```powershell
# Full pytest suite (no live Groq calls in unit tests)
.\.venv\Scripts\python.exe -m pytest -v

# Preflight check skipping live AI calls
.\.venv\Scripts\python.exe scripts/preflight.py --skip-ai

# Generate baseline + RP-2 hidden-text PDF fixtures (gitignored output in tests/attacks/)
.\.venv\Scripts\python.exe scripts/make_attack_pdfs.py --include-rp2

# Print LLM call quota estimate BEFORE running any live evaluation
.\.venv\Scripts\python.exe -m eval.ablation --plan-quota

# Offline 10-case smoke ablation (isolated EvalSandbox, zero live Groq calls)
$env:ALLOW_ABLATION="true"
.\.venv\Scripts\python.exe -m eval.ablation --smoke 10 --cache off --out reports/latest_eval.json --md-out reports/latest_eval.md
```

**Full evaluation quota guidance (`JUDGE_SCOPE=high_risk`, 54 benign + 104 adversarial = 52 docs, 50 high-risk tool calls):**
- `C0`–`C3`: **0** Groq calls (`C3` uses local CPU DeBERTa ONNX).
- `C4`–`C5` shared cache upper bound: **102** unique calls (up to 154 with 1 quarantine retry per doc). If your daily Groq limit is 100, run `C4` on Day 1 (`LLM_CACHE=record`) and `C5` on Day 2 (`LLM_CACHE=record` reusing the `C4` cache), then use `LLM_CACHE=replay` for all reruns. Pass `--allow-live-llm` explicitly when running live.

**Optional Promptfoo evaluation (20 attacks + 10 benign):**
```bash
export API_URL="http://127.0.0.1:8000"
export AGENTSHIELD_TOKEN="<token-from-POST-/session>"
npx promptfoo@latest eval -c eval/promptfooconfig.yaml
```

---

## Limitations & Non-Claims

- **Probabilistic classifiers and judge:** The ingress classifier (`app/ingress.py` / `app/injection.py`) and semantic intent judge (`app/judge.py`) are probabilistic and **will miss subtle or indirect attacks** (for example, `INJ-M20` bypassed both heuristics and Prompt Guard 2 in v1 testing).
- **Small, partly hand-written benchmark:** Our evaluation sets (`54` benign, `104` adversarial; public-adapted plus hand-written adaptive cases) are small and produce wide Wilson 95% confidence intervals. Results apply strictly to those cases and measured intervals.
- **Hardware-dependent latency:** End-to-end and ML latency depend heavily on free-tier CPU hardware, Hugging Face Space cold starts, and Groq / Supabase network round-trips.
- **Approval fatigue:** Holding high-risk actions (`export_csv`, `update_record`, untrusted `send_email`) as `WARN` creates usability friction and can lead reviewers to rubber-stamp approvals if triggered too frequently.
- **Quarantine summaries can still carry false content:** Even schema-validated, tool-less summaries cannot guarantee factual honesty; malicious documents can still embed misleading claims or hallucination-inducing text inside the summary fields.
- **Demo login is not production authentication:** Shared role passcodes issuing HMAC bearer tokens are strictly for demonstration. Production deployments require OIDC/SSO, MFA, per-user identity, and token revocation.
- **Synthetic data only:** All customer records, secrets, policies, emails, and attack PDFs are synthetic placeholders.
- **Explicit non-claim:** AgentShield does **not** claim 100% prompt-injection prevention or a universal "attack prevention rate". Targets (`ABR >= 95%`, `FPR <= 5%`, `deterministic p50 < 5 ms`) are **goals, not claims**.
