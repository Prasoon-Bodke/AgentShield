# AgentShield RP-2 Changelog & Prompt Checklist

> **Note:** The exact titles for prompts `1.1`–`4.7` from the external team plan document were not present in the repository or Prompt 0 v2. Fill in titles directly from the team plan as work begins. Deliverables from Prompt 0 v2 are summarized beneath each track for reference.

## Audit & Prep

- [x] **Prompt 0 v2 Audit & Repo Prep** — `GAP_REPORT.md`, `CHANGELOG_RP2.md`, updated `OWNERS.md`, updated `.env.example`, local member branches from `main` (commit recorded in `COMMITS.md`).

---

## Member 1 — AI / Agent & Evaluation (`member1-ai`)

*Contract deliverables: `app/ingress.py` (DeBERTa ONNX windows, hidden-text, entities), `app/injection.py` (shared ONNX classifier), `app/quarantine.py` (`QuarantineSummary`), `app/egress_dlp.py` (`scrub_output`), `app/judge.py` (high-risk scope + cache), `app/llm_cache.py` (`cached_chat`), `app/agent.py` (summaries only, 5 tools, LangGraph interrupt/resume).*

- [ ] **1.1** — *(TBD from team plan)*
- [ ] **1.2** — *(TBD from team plan)*
- [ ] **1.3** — *(TBD from team plan)*
- [ ] **1.4** — *(TBD from team plan)*
- [ ] **1.5** — *(TBD from team plan)*
- [ ] **1.6** — *(TBD from team plan)*
- [ ] **1.7** — *(TBD from team plan)*

---

## Member 2 — Backend, Policy & Interception (`member2-backend`)

*Contract deliverables: `app/session_state.py` (`SessionContext`, canary, root intent, `mark_untrusted`), `app/shield_config.py` (`ShieldConfig`, `PRESETS` C0–C5), `app/policies.py` (`HIGH_RISK_TOOLS`, 5-tool RBAC, `TOOL_DISABLED`, canary, domain, provenance, `owasp_for`, `ALLOWED_EXT`, `UNION` branch validation), `app/tools.py` (`send_email`, `export_csv`, `update_record`), `app/middleware.py` (`guarded_call` v2, 17-key events, `execute_approved` rechecks + egress scrub), `app/schemas.py`, `app/main.py` (`POST /session`, Bearer auth, `shield=false` gate, `/audit/verify`, `/audit/tamper-demo`, `/outbox`, `/metrics/latest`, `/health` flags).*

- [ ] **2.1** — *(TBD from team plan)*
- [ ] **2.2** — *(TBD from team plan)*
- [ ] **2.3** — *(TBD from team plan)*
- [ ] **2.4** — *(TBD from team plan)*
- [ ] **2.5** — *(TBD from team plan)*
- [ ] **2.6** — *(TBD from team plan)*
- [ ] **2.7** — *(TBD from team plan)*

---

## Member 3 — Database & Persistence (`member3-db`)

*Contract deliverables: `app/database.py` (`save_outbox`, `list_outbox`, `run_update` on `agent_rw`), `app/sandbox_exec.py` (`SandboxExecutor` SQLite + temp docs), `app/audit.py` (hash-chained append-only `log_event` never raising, `verify_chain`, `tamper_demo`, `get_recent_events(limit, filters)`), `app/documents.py` (quarantine summary + ingress flags), `app/approvals.py`, `db/*.sql` migrations (`outbox`, `support_tickets`, `agent_rw`, append-only trigger, hash-chain columns), `scripts/init_db.py`, `scripts/check_privileges.py`.*

- [ ] **3.1** — *(TBD from team plan)*
- [ ] **3.2** — *(TBD from team plan)*
- [ ] **3.3** — *(TBD from team plan)*
- [ ] **3.4** — *(TBD from team plan)*
- [ ] **3.5** — *(TBD from team plan)*
- [ ] **3.6** — *(TBD from team plan)*
- [ ] **3.7** — *(TBD from team plan)*

---

## Member 4 — UI, Sandbox Docs, Evaluation & Deployment (`member4-ui`)

*Contract deliverables: `ui/dashboard.py` (login/Bearer auth, Shield OFF sandbox demo, Verify Chain, Tamper Demo, Outbox, Metrics, Quarantine summary/flags), `workspace/documents/`, `demo_script.md`, `README.md`, benign & adversarial evaluation (ABR, FPR with Wilson intervals, per-layer latency, ablation C0–C5), `scripts/metrics.py`, `scripts/make_attack_pdfs.py`, `scripts/run_attack_suite.py`, `scripts/preflight.py`, `reports/`, `tests/attacks/`, HF Space deployment.*

- [ ] **4.1** — *(TBD from team plan)*
- [ ] **4.2** — *(TBD from team plan)*
- [ ] **4.3** — *(TBD from team plan)*
- [ ] **4.4** — *(TBD from team plan)*
- [ ] **4.5** — *(TBD from team plan)*
- [ ] **4.6** — *(TBD from team plan)*
- [ ] **4.7** — *(TBD from team plan)*
