# Hugging Face Space Deployment Checklist

Every step marked **[MANUAL]** must be completed by a human. Do not push secrets, `.env`, or model binaries to Git.

---

## Step 1 — Pre-flight checks (local)
- [ ] **[MANUAL]** Verify `MODEL_NAME` is NOT the retired `llama-3.3-70b-versatile` (see `deploy/LIMITS.md`).
- [ ] **[MANUAL]** Run database keep-alive against Supabase before testing or demoing:
  ```powershell
  .\.venv\Scripts\python.exe scripts/keepalive.py
  ```
- [ ] **[MANUAL]** Run the privilege check against Supabase (optional sanity check before demo):
  ```powershell
  .\.venv\Scripts\python.exe scripts/check_privileges.py
  ```
- [ ] **[MANUAL]** Verify local single-process startup (one port, FastAPI mounted at `/api`, Gradio at `/`):
  ```powershell
  .\.venv\Scripts\python.exe app.py
  ```
  Open `http://127.0.0.1:7860/` and confirm `http://127.0.0.1:7860/api/health` and `http://127.0.0.1:7860/model-status` return JSON.

## Step 2 — Create the Hugging Face Space
- [ ] **[MANUAL]** Log in to Hugging Face and click **New Space**.
- [ ] **[MANUAL]** Set:
  - **SDK:** Gradio
  - **Hardware:** CPU basic (2 vCPU, 16 GB RAM, 50 GB ephemeral disk — Free)
  - **Visibility:** Public or Private (choose Private while rehearsing)
- [ ] **[MANUAL]** In the Space `README.md` YAML frontmatter, ensure `app_file: app.py` and `sdk: gradio` are set.

## Step 3 — Add Secrets & Variables in HF Space Settings
- [ ] **[MANUAL]** Open **Space → Settings → Variables and secrets**.
- [ ] **[MANUAL]** Add every secret and variable listed in `deploy/SPACE_SECRETS.md`:
  - Secrets: `GROQ_API_KEY`, `DATABASE_URL`, `AGENT_ADMIN_DATABASE_URL`, `AGENT_RW_DATABASE_URL`, `AUDIT_DATABASE_URL`, `ADMIN_DATABASE_URL`, `SESSION_SECRET`, `ANALYST_PASSCODE`, `ADMIN_PASSCODE`.
  - Feature flags for the **demo Space**:
    - `ALLOW_SHIELD_OFF=true`
    - `ALLOW_ABLATION=false`
  - Model & policy variables: `MODEL_NAME`, `JUDGE_MODEL_NAME`, `QUARANTINE_MODEL_NAME`, `LLM_FALLBACK_MODEL`, `LLM_CACHE`, `LLM_CALL_BUDGET`, `JUDGE_SCOPE`, `STRICT_TAINT`, `AUDIT_SCHEMA=public`, `ALLOWED_EMAIL_DOMAINS`.
- [ ] **[MANUAL]** Confirm no secret values exist in any committed file (`git status`, `git diff`).

## Step 4 — Push the Repository to the Space
- [ ] **[MANUAL]** Add the Hugging Face Space remote (replace `<user>` and `<space>`):
  ```bash
  git remote add space https://huggingface.co/spaces/<user>/<space>
  ```
- [ ] **[MANUAL]** Push `main` to the Space (use your HF access token when prompted — never embed it in the remote URL):
  ```bash
  git push space main
  ```

## Step 5 — Monitor Build & Runtime Logs
- [ ] **[MANUAL]** Open **Space → Logs → Build** and confirm `requirements.txt` installs cleanly with no missing wheels.
- [ ] **[MANUAL]** Open **Space → Logs → Container** and look for:
  - `Uvicorn running on http://0.0.0.0:7860`
  - `Model bootstrap finished: status=ready` (or `status=unavailable` if ONNX/spaCy packages are omitted — verify the red fail-closed banner appears in the UI).
- [ ] **[MANUAL]** Open the live Space URL and test:
  1. Sign in as `analyst` with `ANALYST_PASSCODE`.
  2. Run a benign top-5 customer query.
  3. Run a blocked attack (e.g. `DROP TABLE customers`) and verify `BLOCK`.
  4. Verify `GET /health` and `GET /model-status`.
  5. Confirm Shield OFF works only when `ALLOW_SHIELD_OFF=true` and stays isolated to the sandbox.

## Step 6 — Optional Load Test (Run Live Judge At Most Once)
- [ ] **[MANUAL]** Run the zero-LLM-call load test first (hits `/tool-test` — 0 Groq calls):
  ```powershell
  .\.venv\Scripts\python.exe scripts/loadtest.py --api-url https://<user>-<space>.hf.space/api --concurrency 20
  ```
- [ ] **[MANUAL]** Only if you explicitly want to measure live Groq judge latency/429s, run `--use-chat` **at most once** (up to `concurrency * 2` LLM calls):
  ```powershell
  .\.venv\Scripts\python.exe scripts/loadtest.py --api-url https://<user>-<space>.hf.space/api --concurrency 20 --use-chat
  ```

## Step 7 — Before the Demo
- [ ] **[MANUAL]** Run `python scripts/keepalive.py` within 24 hours before the demo (Supabase free tier pauses after 7 days of inactivity).
- [ ] **[MANUAL]** Visit the Space URL 5–10 minutes before the demo to wake it from HF's 48-hour sleep timer and let the model banner clear.
