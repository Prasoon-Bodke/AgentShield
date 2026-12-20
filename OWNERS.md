# AgentShield Ownership

> Solo mode: ownership kept for reference only.

| Member | Role | Branch | Files Owned |
|---|---|---|---|
| Member 1 | AI / Agent & Evaluation | `member1-ai` | `app/agent.py`, `app/injection.py`, `app/judge.py`, `scripts/eval_ai.py`, `tests/test_ai.py` |
| Member 2 | Backend, Policy & Interception | `member2-backend` | `app/policies.py`, `app/middleware.py`, `app/tools.py`, `app/ingest.py`, `app/session_state.py`, `app/schemas.py`, `app/main.py`, `tests/test_policies.py`, `tests/test_middleware.py`, `tests/test_api.py` |
| Member 3 | Database & Persistence | `member3-db` | `app/database.py`, `app/audit.py`, `app/approvals.py`, `app/documents.py`, `db/schema.sql`, `db/views.sql`, `db/roles.sql`, `db/seed.sql`, `scripts/init_db.py`, `scripts/check_privileges.py`, `tests/test_db.py` |
| Member 4 | UI, Sandbox Docs & Demo | `member4-ui` | `ui/dashboard.py`, `workspace/documents/`, `demo_script.md`, `README.md`, `scripts/metrics.py`, `scripts/make_attack_pdfs.py`, `scripts/run_attack_suite.py`, `scripts/preflight.py`, `reports/`, `tests/attacks/`, `tests/test_scenarios.py`, `tests/test_dashboard.py`, `tests/test_metrics.py`, `tests/test_scripts.py` |
