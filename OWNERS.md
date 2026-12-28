# AgentShield Ownership

> **Note:** Section 3 of the external RP-2 plan document was not present in the repository or Prompt 0 v2. Existing v1 ownership is preserved below and extended strictly with the files named in Prompt 0 v2 Contracts v2. Reconcile against the team plan doc if any additional filenames differ.

| Member | Role | Branch | Files Owned |
|---|---|---|---|
| Member 1 | AI / Agent & Evaluation | `member1-ai` | `app/agent.py`, `app/injection.py`, `app/ingress.py`, `app/quarantine.py`, `app/egress_dlp.py`, `app/judge.py`, `app/llm_cache.py`, `scripts/eval_ai.py`, `tests/test_ai.py` |
| Member 2 | Backend, Policy & Interception | `member2-backend` | `app/policies.py`, `app/middleware.py`, `app/tools.py`, `app/ingest.py`, `app/session_state.py`, `app/shield_config.py`, `app/schemas.py`, `app/main.py`, `tests/test_policies.py`, `tests/test_middleware.py`, `tests/test_api.py` |
| Member 3 | Database & Persistence | `member3-db` | `app/database.py`, `app/sandbox_exec.py`, `app/audit.py`, `app/approvals.py`, `app/documents.py`, `db/schema.sql`, `db/views.sql`, `db/roles.sql`, `db/seed.sql`, `scripts/init_db.py`, `scripts/check_privileges.py`, `tests/test_db.py` |
| Member 4 | UI, Sandbox Docs, Eval & Deploy | `member4-ui` | `ui/dashboard.py`, `workspace/documents/`, `demo_script.md`, `README.md`, `GAP_REPORT.md`, `CHANGELOG_RP2.md`, `scripts/metrics.py`, `scripts/make_attack_pdfs.py`, `scripts/run_attack_suite.py`, `scripts/preflight.py`, `reports/`, `tests/attacks/`, `tests/test_scenarios.py`, `tests/test_dashboard.py`, `tests/test_metrics.py`, `tests/test_scripts.py` |
