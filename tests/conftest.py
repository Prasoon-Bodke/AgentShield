"""Shared pytest fixtures and auth token helpers."""

from __future__ import annotations

import os
from uuid import uuid4

import pytest

from app import main, session_state

TEST_SESSION_SECRET = "test-only-synthetic-session-secret-0123456789"
TEST_ANALYST_PASSCODE = "test-analyst-pass"
TEST_ADMIN_PASSCODE = "test-admin-pass"


@pytest.fixture(autouse=True)
def _configure_test_auth_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide deterministic synthetic auth secrets for every test."""
    monkeypatch.setenv("SESSION_SECRET", TEST_SESSION_SECRET)
    monkeypatch.setenv("ANALYST_PASSCODE", TEST_ANALYST_PASSCODE)
    monkeypatch.setenv("ADMIN_PASSCODE", TEST_ADMIN_PASSCODE)
    main.clear_login_failures()


def make_token(
    role: str = "analyst",
    session_id: str | None = None,
    *,
    ttl_seconds: int = main.TOKEN_TTL_SECONDS,
    create_ctx: bool = True,
) -> str:
    """Create a signed bearer token for role (and optionally register its SessionContext)."""
    if not os.getenv("SESSION_SECRET"):
        os.environ["SESSION_SECRET"] = TEST_SESSION_SECRET
    sid = session_id or f"test-{role}-{uuid4().hex[:8]}"
    if create_ctx:
        session_state.create_context(sid, role)
    return main.issue_token(sid, role, ttl_seconds=ttl_seconds)


def auth_headers(
    role: str = "analyst",
    session_id: str | None = None,
    *,
    ttl_seconds: int = main.TOKEN_TTL_SECONDS,
    create_ctx: bool = True,
) -> dict[str, str]:
    """Return an Authorization: Bearer header dict built from make_token."""
    token = make_token(
        role=role,
        session_id=session_id,
        ttl_seconds=ttl_seconds,
        create_ctx=create_ctx,
    )
    return {"Authorization": f"Bearer {token}"}
