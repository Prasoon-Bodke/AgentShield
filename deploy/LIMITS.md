# Free-Tier Limits (Verified 2026-12-29)

Free-tier quotas and model availability change frequently. Re-verify these numbers in each provider's dashboard before the demo.

---

## 1. Hugging Face Spaces (CPU Basic)

| Resource | Free-tier limit | Notes |
| --- | --- | --- |
| Compute | 2 vCPU | Shared CPU Basic hardware |
| RAM | 16 GB | Ample for FastAPI + Gradio + quantized ONNX DeBERTa + spaCy `en_core_web_sm` + Presidio |
| Ephemeral Disk | 50 GB | Wiped on Space restart/rebuild; download/export models into a cache directory at startup |
| Price | $0 / hour | CPU Basic |
| Auto-sleep | 48 consecutive hours of inactivity | Auto-wakes on next HTTP visit (cold start triggers model download/load if ephemeral disk was wiped) |
| Account notes | Plan/concurrency limits may apply | Free personal accounts may face concurrent runtime restrictions for interactive SDKs (Gradio/Docker) vs Static Spaces — confirm in your HF account billing/Spaces UI |

**References:**
- [Hugging Face Spaces Overview](https://huggingface.co/docs/hub/spaces-overview)
- [Hugging Face Spaces Pricing](https://huggingface.co/pricing)

---

## 2. Groq API (Free Tier)

> **IMPORTANT — Retired Model Alert (verified 2026-12-29):**
> **`llama-3.3-70b-versatile` was retired from Groq's free and developer self-serve tiers on August 16, 2026** (restricted to Enterprise; calls return `404` / `model_decommissioned`).
> `.env.example` currently lists `MODEL_NAME=llama-3.3-70b-versatile` — the team should switch `MODEL_NAME` to an active free-tier model such as `openai/gpt-oss-120b` or `qwen/qwen3.8-27b` before running the live Space.

Typical active free-tier limits (applied per organization, per model):

| Limit | Typical Free-Tier Range | Impact on AgentShield |
| --- | --- | --- |
| Requests per minute (RPM) | ~10 – 30 RPM | Burst traffic (e.g. 20 concurrent users) will trigger HTTP `429` quickly; use `LLM_CALL_BUDGET`, retries with backoff, and `LLM_CACHE=replay` for demos/evals |
| Requests per day (RPD) | ~100 – 1,000 RPD | Keep `JUDGE_SCOPE=high_risk` (default) so the judge is only called for high-risk tools |
| Tokens per minute (TPM) | ~8,000 TPM (model-dependent) | Large tool results or prompts can hit TPM; quarantine summaries are capped at 800 chars |
| Tokens per day (TPD) | ~200,000 TPD (model-dependent) | Monitor usage in Groq Console during rehearsal |

Always check exact current per-model numbers in Groq Console under **Settings → Limits** / **Models**.

**References:**
- [Groq Rate Limits Documentation](https://console.groq.com/docs/rate-limits)
- [Groq Supported Models](https://console.groq.com/docs/models)
- [Groq Deprecations](https://console.groq.com/docs/deprecations)

---

## 3. Supabase (Free Tier)

| Resource | Free-tier limit | Notes |
| --- | --- | --- |
| Database size | 500 MB per project | Plenty for synthetic customers, tickets, outbox, approvals, documents, and audit chain |
| Inactivity pause | **Pauses after 7 days of inactivity** | Restorable from dashboard for up to 1 year; paid plans never pause. Run `scripts/keepalive.py` before the demo |
| Network egress | 5 GB standard + 5 GB cached egress / org / month | Keep queries bounded (`DEFAULT_MAX_ROWS = 50`, `MAX_OUTBOX_LIMIT = 500`) |
| Active projects | Up to 2 active free projects per org | — |
| File storage | 1 GB total (50 MB max single file upload) | AgentShield uploads are capped at 5 MB in `app/main.py` |
| Auth / Edge Functions | 50,000 MAU / 500,000 invocations | Not used by AgentShield |
| Backups | No automated daily backups on Free tier | Keep SQL migrations and `db/seed.sql` in Git |

**References:**
- [Supabase Pricing](https://supabase.com/pricing)
- [Supabase Project Pausing](https://supabase.com/docs/guides/platform/migrating-and-upgrading-projects#project-pausing)
- [Supabase Egress / Quotas](https://supabase.com/docs/guides/platform/manage-your-usage/egress)
