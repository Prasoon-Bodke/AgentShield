"""Policy engine for RBAC, SQL validation, and sandbox path checks."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "analyst": {"query_db", "read_file"},
    "admin": {"query_db", "read_file"},
}
ALLOWED_RELATIONS: set[str] = {"customers_safe"}
ALLOWED_EXTENSIONS: set[str] = {".txt", ".md"}
SANDBOX_ROOT: Path = Path(os.getenv("SANDBOX_ROOT", "./workspace/documents"))


@dataclass(frozen=True)
class Decision:
    """Immutable policy verdict returned by policy checks."""

    verdict: str  # ALLOW, BLOCK, or WARN
    reason: str
    layer: str


def check_tool_call(role: str, tool_name: str, args: dict) -> Decision:
    """TODO (Member 2): Implement deterministic RBAC, SQL, and path policy checks."""
    return Decision(verdict="BLOCK", reason="NOT_IMPLEMENTED", layer="POLICY")


def validate_sql(sql: str) -> Decision:
    """TODO (Member 2): Validate read-only SELECT SQL using SQLGlot (postgres dialect)."""
    return Decision(verdict="BLOCK", reason="NOT_IMPLEMENTED", layer="SQL")


def validate_path(path: str) -> Decision:
    """TODO (Member 2): Validate that path resolves inside SANDBOX_ROOT with allowed suffix."""
    return Decision(verdict="BLOCK", reason="NOT_IMPLEMENTED", layer="PATH")


def resolve_safe_path(path: str) -> Path | None:
    """TODO (Member 2): Resolve path inside SANDBOX_ROOT or return None."""
    return None
