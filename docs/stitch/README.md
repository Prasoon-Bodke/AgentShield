# AgentShield — Stitch UI Reference Pack

This folder contains the exported HTML reference screens and metadata from the **AgentShield Security Dashboard** Stitch project so another developer or AI coding agent can implement the frontend without needing Stitch access.

> **Status:** Reference only — no frontend code was built or modified during export.

## Source Project

- **Stitch Project Title:** AgentShield Security Dashboard
- **Project ID:** `3981360521162663804`
- **Resource Name:** `projects/3981360521162663804`
- **Design System Asset:** `assets/canvas_node_node_8422137739813859633`
- **Manifest:** [manifest.json](manifest.json)
- **Project Thumbnail:** [images/project-thumbnail.png](images/project-thumbnail.png)
- **Shared Embedded Asset:** [images/embedded-asset-1.png](images/embedded-asset-1.png) (deduplicated from the inline base64 PNG embedded in screens 01–17)

## Design System Summary

Extracted from the exported HTML screens:

- **Styling:** Tailwind CSS (`forms`, `container-queries` plugins)
- **Fonts:**
  - `Inter` (400, 500, 600, 700) — UI & body text
  - `Source Code Pro` (500) — IDs, codes, technical values
  - `Material Symbols Outlined` — icons
- **Navigation Shell:** Persistent top bar with status pills (`Session clean`, `Connected`) and 9 views: `Chat`, `Documents`, `Approvals`, `Side-by-side`, `Audit`, `Overview`, `Metrics`, `Outbox`, `Settings`
- **Visual Patterns:** KPI cards, status badges/pills, alert/warning banners, HTML `<table>` layouts, `<aside>` trace/context sidebar in Chat, and a `fixed inset-0` backdrop-blur modal overlay for approval confirmation
- **Charts:** No `<canvas>` charts; screens are card-, pill-, and table-driven
- **Client-side JS in mocks:** Minimal — attachment chip add/remove (`Chat`), clicking a row to populate the detail panel (`Approvals`), and password visibility toggle (`Login`)

## Exported Screens (18)

| # | Screen | HTML | Reference Image | Size (px) | Notes |
|---|---|---|---|---|---|
| 1 | Login | [01-login.html](screens/01-login.html) | [01-login.png](images/01-login.png) | 1440 × 1024 | Role toggle (`Analyst`/`Admin`), passcode visibility toggle, inline error |
| 2 | Chat | [02-chat.html](screens/02-chat.html) | [02-chat.png](images/02-chat.png) | 1440 × 1024 | Shield ON/OFF toggle, latest-block banner, embedded tables, `<aside>` panel |
| 3 | Chat — Approval Modal | [03-chat-approval-modal.html](screens/03-chat-approval-modal.html) | [03-chat-approval-modal.png](images/03-chat-approval-modal.png) | 1440 × 1024 | Floating approval modal overlay (`backdrop-blur`, `fixed inset-0`) |
| 4 | Chat — Demo Mode | [04-chat-demo-mode.html](screens/04-chat-demo-mode.html) | [04-chat-demo-mode.png](images/04-chat-demo-mode.png) | 1440 × 1024 | Demo mode state variant |
| 5 | Chat — Shield OFF | [05-chat-shield-off.html](screens/05-chat-shield-off.html) | [05-chat-shield-off.png](images/05-chat-shield-off.png) | 1280 × 1024 | Unshielded state variant |
| 6 | Documents | [06-documents.html](screens/06-documents.html) | [06-documents.png](images/06-documents.png) | 1280 × 1024 | Document list & upload view |
| 7 | Documents — Flagged | [07-documents-flagged.html](screens/07-documents-flagged.html) | [07-documents-flagged.png](images/07-documents-flagged.png) | 1280 × 1024 | Flagged document state variant |
| 8 | Approvals | [08-approvals.html](screens/08-approvals.html) | [08-approvals.png](images/08-approvals.png) | 1280 × 1024 | Auto-refresh approval queue with row-click detail panel |
| 9 | Approvals — Approved | [09-approvals-approved.html](screens/09-approvals-approved.html) | [09-approvals-approved.png](images/09-approvals-approved.png) | 1280 × 1024 | Approved state variant |
| 10 | Approvals — Read-only | [10-approvals-read-only.html](screens/10-approvals-read-only.html) | [10-approvals-read-only.png](images/10-approvals-read-only.png) | 1280 × 1024 | Analyst / read-only state variant |
| 11 | Side-by-side | [11-side-by-side.html](screens/11-side-by-side.html) | [11-side-by-side.png](images/11-side-by-side.png) | 1280 × 1183 | Sandbox comparison with warning banner & reset/run controls |
| 12 | Side-by-side — Disabled | [12-side-by-side-disabled.html](screens/12-side-by-side-disabled.html) | [12-side-by-side-disabled.png](images/12-side-by-side-disabled.png) | 1280 × 1024 | Disabled state variant |
| 13 | Audit | [13-audit.html](screens/13-audit.html) | [13-audit.png](images/13-audit.png) | 1440 × 1057 | Filterable audit log (`Verdict`, `Tool`, `Stage`, `OWASP`, search) |
| 14 | Overview | [14-overview.html](screens/14-overview.html) | [14-overview.png](images/14-overview.png) | 1280 × 1347 | Security overview & decisions by layer |
| 15 | Metrics | [15-metrics.html](screens/15-metrics.html) | [15-metrics.png](images/15-metrics.png) | 1440 × 2218 | Evaluation run summary, ABR/FPR KPI cards & tables |
| 16 | Outbox | [16-outbox.html](screens/16-outbox.html) | [16-outbox.png](images/16-outbox.png) | 1440 × 1024 | Simulated outbound emails view |
| 17 | Settings | [17-settings.html](screens/17-settings.html) | [17-settings.png](images/17-settings.png) | 1440 × 1241 | Configuration & theme/session settings |
| 18 | System & Empty States | [18-system-empty-states.html](screens/18-system-empty-states.html) | [18-system-empty-states.png](images/18-system-empty-states.png) | 1280 × 512 | Shared empty, error, and loading state references |

> **Note on file size:** Each exported HTML file is large (~3–6 MB) because Stitch embeds inline assets directly in the HTML. Treat them as local visual/markup references rather than copying raw files into production bundles. The rendered PNG screenshots in `images/` are compact (~31–242 KB each).

## Backend API Contract (`app/main.py`)

The UI talks exclusively to the FastAPI backend over HTTP (never import `app.*` from UI code). Current routes:

- `GET /health`
- `POST /session`
- `POST /chat`
- `GET /events`
- `POST /tool-test`
- `POST /upload`
- `GET /approvals`
- `POST /approvals/{approval_id}/decision`
- `GET /audit/verify`
- `POST /audit/tamper-demo`
- `GET /outbox`
- `GET /metrics/latest`

Refer to `app/schemas.py` for exact request/response models.

> **CORS Note:** `CORSMiddleware` is **not** currently configured in `app/main.py`. If building a separate frontend served on a different origin/port (e.g., React/Vite), proxy API requests through the dev server or request CORS support from Member 2 (backend owner).

## Repo Rules & Reuse

Before implementing, read:

- `AGENTS.md` — repository rules, security-first defaults, no hardcoded secrets, synthetic data only, and mandatory `COMMITS.md` append-only commit logging
- `OWNERS.md` — file ownership (`ui/dashboard.py` and `tests/test_dashboard.py` belong to Member 4; do not edit `app/`, `db/`, `scripts/`, or `supabase/` unless approved)
- `ui/messages.py` — existing human-readable helper functions (`derive_owasp`, `describe_audit_verify`, `describe_event`, `describe_tamper_demo`, `describe_upload_result`, `format_tool_args_sentence`, `format_verdict_label`, `reason_sentence`)
- `ui/dashboard.py` — existing HTTP client patterns and state handling (currently Gradio `6.34.0`)

## Ready-to-Paste Handoff Prompt (for Another AI Coding Agent)

```text
Implement the AgentShield frontend using the reference screens in docs/stitch/README.md and docs/stitch/screens/*.html.

Constraints:
- Follow AGENTS.md and OWNERS.md strictly. Do not modify app/, db/, scripts/, or supabase/.
- Communicate exclusively with the existing FastAPI backend endpoints listed in docs/stitch/README.md and typed in app/schemas.py. Never import app.* into UI code.
- Never hardcode secrets, API keys, tokens, or passcodes. Use environment variables and real session auth.
- Reuse the messaging/formatting conventions in ui/messages.py where applicable.
- Ask before adding unapproved dependencies.

Build in phases, verifying after each phase:
1. Design tokens (Inter, Source Code Pro, Material Symbols), persistent top nav shell, and Login view (01-login.html).
2. Chat view and state variants (02-chat.html, 03-chat-approval-modal.html, 04-chat-demo-mode.html, 05-chat-shield-off.html).
3. Documents, Approvals, and Side-by-side views + variants (06 through 12).
4. Audit, Overview, Metrics, Outbox, Settings, and System & Empty States (13 through 18).
```
