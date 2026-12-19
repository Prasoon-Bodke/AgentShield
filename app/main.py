"""FastAPI gateway for AgentShield."""

from __future__ import annotations

from fastapi import FastAPI

app = FastAPI(title="AgentShield API")


@app.get("/health")
def health() -> dict[str, str]:
    """TODO (Member 2): Add /chat, /upload, /events, /approvals, and /tool-test endpoints."""
    return {"status": "ok"}
