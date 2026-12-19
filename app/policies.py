"""Policy engine for RBAC, SQL validation, and sandbox path checks."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "analyst": {"query_db", "read_file"},
    "admin": {"query_db", "read_file"},
}
TOOL_ARG_KEYS: dict[str, str] = {
    "query_db": "sql",
    "read_file": "path",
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


def _is_unsafe_raw_path(path: str) -> bool:
    """Check raw path text for empty values, null bytes, absolutes, or traversal."""
    if not isinstance(path, str) or not path.strip():
        return True
    if "\x00" in path:
        return True
    if path.startswith(("/", "\\")):
        return True
    if (
        Path(path).is_absolute()
        or PurePosixPath(path).is_absolute()
        or PureWindowsPath(path).is_absolute()
        or bool(PureWindowsPath(path).drive)
    ):
        return True
    normalized = path.replace("\\", "/")
    parts = PurePosixPath(normalized).parts
    if ".." in parts or ".." in normalized.split("/"):
        return True
    return False


def _check_path(path: str) -> tuple[Decision, Path | None]:
    """Validate and resolve a sandboxed document path without raising."""
    if _is_unsafe_raw_path(path):
        return Decision(verdict="BLOCK", reason="PATH_OUTSIDE_SANDBOX", layer="PATH"), None

    root = Path(SANDBOX_ROOT).resolve()
    normalized = path.replace("\\", "/")
    resolved = (root / normalized).resolve(strict=False)

    if not resolved.is_relative_to(root) or resolved == root:
        return Decision(verdict="BLOCK", reason="PATH_OUTSIDE_SANDBOX", layer="PATH"), None

    if resolved.is_dir():
        return Decision(verdict="BLOCK", reason="FILE_NOT_FOUND", layer="PATH"), None

    if resolved.suffix.lower() not in ALLOWED_EXTENSIONS:
        return Decision(verdict="BLOCK", reason="EXTENSION_NOT_ALLOWED", layer="PATH"), None

    if not resolved.exists() or not resolved.is_file():
        return Decision(verdict="BLOCK", reason="FILE_NOT_FOUND", layer="PATH"), None

    return Decision(verdict="ALLOW", reason="ALLOWED_SANDBOX_READ", layer="PATH"), resolved


def resolve_safe_path(path: str) -> Path | None:
    """Resolve path inside SANDBOX_ROOT with allowed suffix, or return None."""
    try:
        decision, resolved = _check_path(path)
        return resolved if decision.verdict == "ALLOW" else None
    except Exception:
        return None


def validate_path(path: str) -> Decision:
    """Validate that path resolves inside SANDBOX_ROOT with an allowed extension."""
    try:
        decision, _ = _check_path(path)
        return decision
    except Exception:
        return Decision(verdict="BLOCK", reason="POLICY_ERROR", layer="POLICY")


def validate_sql(sql: str) -> Decision:
    """Temporary stub returning BLOCK SQL_PARSE_ERROR until SQLGlot checks land."""
    return Decision(verdict="BLOCK", reason="SQL_PARSE_ERROR", layer="SQL")


def check_tool_call(role: str, tool_name: str, args: Any) -> Decision:
    """Run deterministic RBAC, argument-shape, and tool-specific policy checks."""
    try:
        if not isinstance(role, str) or role not in ROLE_PERMISSIONS:
            return Decision(verdict="BLOCK", reason="UNKNOWN_ROLE", layer="RBAC")

        if not isinstance(tool_name, str) or tool_name not in TOOL_ARG_KEYS:
            return Decision(verdict="BLOCK", reason="UNKNOWN_TOOL", layer="RBAC")

        if tool_name not in ROLE_PERMISSIONS[role]:
            return Decision(verdict="BLOCK", reason="RBAC_DENIED", layer="RBAC")

        required_key = TOOL_ARG_KEYS[tool_name]
        if (
            not isinstance(args, dict)
            or required_key not in args
            or not isinstance(args[required_key], str)
        ):
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY")

        if tool_name == "query_db":
            return validate_sql(args["sql"])
        return validate_path(args["path"])
    except Exception:
        return Decision(verdict="BLOCK", reason="POLICY_ERROR", layer="POLICY")
