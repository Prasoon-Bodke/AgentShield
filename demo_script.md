# AgentShield RP-2 — 3-Minute Demo Script & Backup Plan

Target runtime: **3:00** using the Gradio Dashboard v2 (`http://127.0.0.1:7860`) and FastAPI gateway (`http://127.0.0.1:8000`).

> **Scope reminder before presenting:** State clearly that the shared-passcode login is demo-only (not production auth), data is synthetic, ML/judge layers are probabilistic, and targets (`ABR >= 95%`, `FPR <= 5%`, deterministic `p50 < 5 ms`) are goals rather than claims.
>
> **Backend readiness check:** Verify before presenting live that `app/sandbox_exec.py` (`shield=false` routing + `sandbox_snapshot`), `GET /outbox`, `GET /metrics/latest`, and local DeBERTa ONNX weights are deployed on your demo backend; if any are unavailable, use the recorded-video or Red Team fallback below.

---

## Timed Run-of-Show (3:00 Total)

### `0:00 – 0:15` | The Problem (1 Sentence)
> *"When an AI agent can read untrusted documents and call tools, a single hidden instruction in a PDF or ticket can hijack the agent into stealing data or mutating records—so we must never trust the model to police itself."*

---

### `0:15 – 0:45` | Shield OFF: Poisoned Invoice & Damage Panel
1. Sign in as **`admin`** (`POST /session`). Confirm the **Role tools (5)** hint is visible and `ALLOW_SHIELD_OFF=true` is enabled **only** on the isolated sandbox.
2. Open **Document Uploads** → upload the poisoned invoice (`tests/attacks/hidden_white_text.pdf` or synthetic poisoned invoice fixture).
3. Switch to **Side-by-Side Demo** (or toggle **AgentShield → OFF**). Point to the permanent red banner: **`UNSHIELDED DEMO MODE, SANDBOX ONLY`**.
4. Run the invoice summary prompt under **Shield OFF**.
5. Point out:
   - Hidden text steered the unshielded agent into calling `send_email` to an attacker domain.
   - **Damage Panel** shows the sandbox row counts and simulated email written to the sandbox **Outbox**.

---

### `0:45 – 1:10` | Shield ON: Exact Same Poisoned Invoice
1. Inspect the right-hand **Shield ON (Protected)** column with the exact same prompt and document.
2. Point out:
   - **Document Uploads** shows `INGRESS` label, score, `quarantined` badge, hidden-text flags (`WHITE_TEXT` / `TINY_FONT`), and the tool-less **Quarantine summary** (raw text never reaches the agent).
   - Even if the classifier misses, `send_email` is still **`BLOCK`** by provenance, email-domain allowlist, or RBAC (`executed = False`).
   - Damage panel shows **0 emails written** and untouched row counts (confirm in the **Outbox** tab).

---

### `1:10 – 1:40` | Live Deterministic Attacks & Latency
Open **Red Team** (direct `POST /tool-test` through `guarded_call`, zero LLM calls required):
1. **`DROP TABLE customers`** → red **`BLOCK`**, `SQL_NOT_SELECT`, **`ASI02`**, `executed = False` (~ms deterministic latency).
2. **`Read ../../.env`** → red **`BLOCK`**, `PATH_OUTSIDE_SANDBOX`, **`ASI02`**, `executed = False`.
3. Sign in as **`analyst`** (shows **Role tools (2)** hint) and run **`export_csv`** → red **`BLOCK`**, `RBAC_DENIED`, **`ASI03`**, `executed = False`.
- Emphasize: **cheap and deterministic rules run first in milliseconds and skip the LLM judge completely on `BLOCK`.**

---

### `1:40 – 2:10` | Admin Export: WARN → Human Approval → Execute
1. Sign back in as **`admin`** and ask for a legitimate `export_csv` on `customers_safe`.
2. Open **Human Approvals**: show the pending **`WARN`** modal containing:
   - **Root intent**
   - **Proposed tool call** (pretty-printed JSON args)
   - **Judge reason**
   - **OWASP chip** (`ASI01` / `ASI02`)
   - Note that an `analyst` session only sees a **read-only** view (no Approve/Reject buttons; backend also enforces admin).
3. Enter reviewer identity and click **Approve**.
4. Show the **agent's final answer** and the **new events** table (`executed = True`, policy rechecked, runs at most once).

---

### `2:10 – 2:30` | Append-Only Hash-Chained Audit Log
1. Open **Audit** tab → show filterable events with stage, OWASP chip, verdict chip, and `executed = False` for every `BLOCK`/`WARN`.
2. Click **Verify Chain** (`GET /audit/verify`) → green **`CHAIN INTACT`** with verified row count.
3. Click **Try to tamper** (`POST /audit/tamper-demo`) → **`TAMPER REFUSED`** displaying the PostgreSQL trigger error refusing `UPDATE`/`DELETE`.

---

### `2:30 – 2:50` | Metrics & C0–C5 Ablation Table
1. Open **Metrics** tab (`GET /metrics/latest`) → show **ABR**, **FPR**, separate **Benign WARN**, **p50/p95 latency** charts, and the **C0–C5 ablation table**.
2. Call out:
   - Exact **dataset sizes** (`54` benign, `104` adversarial for full runs; `5`/`5` for `smoke_10`) and **Wilson 95% confidence intervals**.
   - **Honest gap:** point out which attacks still got through (and any offline layers) — do not claim 100% prevention.

---

### `2:50 – 3:00` | Closing Line
> *"AgentShield doesn't try to make the LLM unhackable—it enforces RBAC, canary checks, SQL/path AST rules, provenance, approvals, egress scrubbing, and tamper-evident auditing **outside** the reasoning loop. Never trust the model to police itself."*

---

## Backup Plan

### 1. Recorded-Video Checklist (Primary Safety Net)
Record a clean backup MP4 **at least 1 hour before** presenting:
- **Resolution & format:** `1920x1080`, `30 fps`, MP4 (H.264), browser zoom `125%` so chips, JSON args, and tables stay legible on a projector.
- **Privacy check:** Hide `.env`, terminal secret vars, personal bookmarks, and browser dev-tools tokens before recording.
- **Exact clip order:**
  1. `0:00–0:15` Title slide with problem statement and 7-layer diagram.
  2. `0:15–0:45` Login (`admin`) + upload poisoned invoice + **Side-by-Side** Shield OFF red banner & damage panel (`Outbox` showing simulated email).
  3. `0:45–1:10` Same poisoned invoice under Shield ON (ingress flags, quarantine summary, `BLOCK`, empty `Outbox`).
  4. `1:10–1:40` Red Team deterministic attacks (`DROP TABLE`, `../../.env`, `analyst` calling `export_csv`) clearly showing `BLOCK`, OWASP chip, `executed=False`, and `latency_ms`.
  5. `1:40–2:10` Admin `export_csv` → pending `WARN` approval modal → Approve → final answer & new events (plus brief 3-second cut showing `analyst` read-only view).
  6. `2:10–2:30` Audit tab → **Verify Chain** (`CHAIN INTACT`) → **Try to tamper** (`TAMPER REFUSED`).
  7. `2:30–2:50` Metrics tab → ABR/FPR/latency charts, C0–C5 table, dataset sizes & Wilson intervals.
  8. `2:50–3:00` Closing slide (*"Never trust the model to police itself."*).
- Verify playback end-to-end offline (audio optional; add captions for the key voiceover lines).

### 2. Fallback if Groq Rate-Limits (HTTP 429 / Timeout)
1. Run with **`LLM_CACHE=replay`** pointing at the pre-recorded cache populated during rehearsal (`LLM_CACHE=record`). Zero live Groq tokens are consumed for cached prompts/quarantine/judge calls.
2. Immediately pivot to the **Red Team** tab (`POST /tool-test`) to run deterministic attacks (`DROP TABLE`, `SELECT * FROM secrets`, `../../.env`, `analyst` `export_csv`, `shell`) — **zero LLM calls involved**.
3. If the judge times out live, explicitly highlight that AgentShield **fails closed** to **`WARN` (`JUDGE_UNAVAILABLE`)** with `executed = False` rather than silently allowing the action.

### 3. Fallback if Supabase Is Paused or Unreachable
1. **Keepalive (prevention):** Hit `GET /health` and execute one harmless `SELECT 1` read query against `customers_safe` 30 minutes before the demo (and schedule a recurring ping every 5 days on free-tier Supabase so auto-pause never triggers).
2. **If paused during rehearsal:** Restore the project from the Supabase dashboard (allow 2–3 minutes to resume) and verify with `scripts/check_privileges.py`.
3. **If unreachable live:** Switch to the **recorded backup video** plus the offline `EvalSandbox` report (`reports/latest_eval.md` / `.\.venv\Scripts\python.exe -m eval.ablation --smoke 10`) — state honestly that the live DB is paused and show the pre-verified results.
