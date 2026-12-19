# AgentShield

Zero-trust runtime security middleware for AI agents that intercepts every tool call (`query_db`, `read_file`) through `app/middleware.py:guarded_call` before execution.

## Setup (Windows PowerShell)

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
# Fill in your values inside .env (never commit .env)
```

## Setup (macOS / Linux)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
# Fill in your values inside .env (never commit .env)
```

## Initialize Database

```bash
python scripts/init_db.py
```

## Run API

```bash
uvicorn app.main:app --reload
```

## Run UI

```bash
python ui/dashboard.py
```

## Run Tests

```bash
pytest
```
