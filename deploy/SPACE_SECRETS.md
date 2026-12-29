# Hugging Face Space Secrets & Variables

Add these under **Space Settings → Variables and secrets** in the Hugging Face UI.
Never commit real values, keys, passcodes, or database URLs to Git or `.env`.

> **Space Feature Flags for the Public Demo Space:**
> - `ALLOW_SHIELD_OFF=true` **only** on the isolated demo Space (enables the sandboxed Shield OFF comparison).
> - `ALLOW_ABLATION=false` on the demo Space (keeps full AgentShield presets enforced).

---

## Secrets (store as HF **Secrets**, encrypted)

| Name | Purpose |
| --- | --- |
| `GROQ_API_KEY` | API key for Groq LLM inference (agent, judge, quarantine reader). |
| `DATABASE_URL` | PostgreSQL connection URL for the `agent_readonly` role (reads `customers_safe`, used by `scripts/keepalive.py`). |
| `AGENT_ADMIN_DATABASE_URL` | PostgreSQL connection URL for the `agent_admin_readonly` role (if configured for admin reads; on Supabase pooler include `.<project-ref>` in username). |
| `AGENT_RW_DATABASE_URL` | PostgreSQL connection URL for the `agent_rw` role (`support_tickets` updates and `outbox` inserts). |
| `AUDIT_DATABASE_URL` | PostgreSQL connection URL for the `agent_writer` role (append-only `security_events`, `approvals`, `documents`). |
| `ADMIN_DATABASE_URL` | PostgreSQL connection URL for admin/owner role (outbox listing and admin migrations only; never used for agent queries). |
| `SESSION_SECRET` | Random hex secret used to HMAC-sign 12-hour session bearer tokens. |
| `ANALYST_PASSCODE` | Passcode required to obtain an `analyst` session token via `POST /session`. |
| `ADMIN_PASSCODE` | Passcode required to obtain an `admin` session token via `POST /session`. |

---

## Variables (store as HF **Variables** or Secrets)

| Name | Purpose |
| --- | --- |
| `MODEL_NAME` | Primary Groq model for the agent loop. (Do **not** use retired `llama-3.3-70b-versatile`; pick an active free-tier model — see `deploy/LIMITS.md`.) |
| `JUDGE_MODEL_NAME` | Groq model for the semantic intent judge. |
| `QUARANTINE_MODEL_NAME` | Groq model for the quarantined document summarizer. |
| `LLM_FALLBACK_MODEL` | Optional fallback Groq model used only after repeated HTTP `429` responses from `MODEL_NAME`. |
| `LLM_CACHE` | LLM cache mode: `off`, `record`, or `replay` (default `off`). |
| `LLM_CALL_BUDGET` | Maximum LLM calls per session across agent, quarantine, and judge (e.g. `40`). |
| `JUDGE_SCOPE` | When to invoke the semantic judge: `high_risk` (default) or `all`. |
| `STRICT_TAINT` | When `true`, marks every tool call `WARN` on untrusted sessions (default `false`). |
| `AUDIT_SCHEMA` | PostgreSQL schema for `security_events` (use `public` in production). |
| `SANDBOX_ROOT` | Directory allowed for `read_file` tool (default `./workspace/documents`). |
| `EXPORT_DIR` | Directory allowed for `export_csv` output (default `./workspace/exports`). |
| `ONNX_MODEL_DIR` | Cache directory for the local quantized ONNX DeBERTa prompt-injection classifier (not committed to Git; downloaded on first start). |
| `SPACY_MODEL_NAME` | Optional spaCy model name to download on startup (default `en_core_web_sm`). |
| `MODEL_CACHE_DIR` | Optional base cache directory used by `app.py` startup loader when `ONNX_MODEL_DIR` is not set. |
| `ALLOWED_EMAIL_DOMAINS` | Comma-separated allowlist of recipient domains for `send_email` (e.g. `example.com`). |
| `ALLOW_SHIELD_OFF` | Set to `true` **only** on the demo Space so the isolated sandbox Shield OFF demo is available; `false` everywhere else. |
| `ALLOW_ABLATION` | Set to `false` on the demo Space so ablation presets C0–C5 are locked off. |
| `API_URL` | Base URL the Gradio dashboard calls for the mounted FastAPI API. Set automatically by `app.py` in single-process Space mode (e.g. `http://127.0.0.1:7860/api`). |
| `PROMPT_GUARD_MODEL` | Optional legacy v1 classifier model name read by `app/injection.py`. |
| `PORT` | Server listen port inside the container (Hugging Face Spaces defaults to `7860`). |
