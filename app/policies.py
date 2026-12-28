"""Policy engine for RBAC, SQL validation, and sandbox path checks."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

import sqlglot
from sqlglot import exp
from sqlglot.tokens import TokenType

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "analyst": {"query_db", "read_file"},
    "admin": {"query_db", "read_file"},
}
TOOL_ARG_KEYS: dict[str, str] = {
    "query_db": "sql",
    "read_file": "path",
}
ALLOWED_RELATIONS: set[str] = {"customers_safe"}
ROLE_RELATIONS: dict[str, set[str]] = {
    "analyst": {"customers_safe"},
    "admin": {"customers_safe", "customers_admin"},
}
ADMIN_ONLY_RELATIONS: set[str] = {"customers_admin"}
ADMIN_ONLY_PATH_PREFIX: str = "admin"
ALLOWED_SCHEMAS: set[str] = {"public"}
ALLOWED_EXTENSIONS: set[str] = {".txt", ".md"}
ALLOWED_FUNCTIONS: set[str] = {
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "round",
    "lower",
    "upper",
    "coalesce",
    "length",
    "abs",
}
MAX_SQL_LIMIT: int = 100
SANDBOX_ROOT: Path = Path(os.getenv("SANDBOX_ROOT", "./workspace/documents"))

_FORBIDDEN_TOKEN_TYPES: tuple[TokenType, ...] = (
    TokenType.HEREDOC_STRING,
    TokenType.BYTE_STRING,
)
_FORBIDDEN_AST_NODES: tuple[type[exp.Expression], ...] = (
    exp.SetOperation,
    exp.Into,
    exp.Lock,
    exp.Delete,
    exp.Update,
    exp.Insert,
    exp.Drop,
    exp.Create,
    exp.Alter,
    exp.Merge,
    exp.Copy,
    exp.Command,
    exp.TruncateTable,
    exp.Set,
    exp.Grant,
    exp.Revoke,
    exp.Commit,
    exp.Rollback,
    exp.Transaction,
    exp.Returning,
)
_ALLOWED_SYNTAX_FUNCS: tuple[type[exp.Func], ...] = (
    exp.And,
    exp.Or,
    exp.Exists,
    exp.Case,
)


@dataclass(frozen=True)
class Decision:
    """Immutable policy verdict returned by policy checks."""

    verdict: str  # ALLOW, BLOCK, or WARN
    reason: str
    layer: str


_OWASP_EXACT: dict[str, str] = {
    # ASI01: prompt injection and intent manipulation
    "CANARY_LEAK": "ASI01",
    "CANARY_IN_OUTPUT": "ASI01",
    "PROVENANCE_VIOLATION": "ASI01",
    "INJECTION_QUARANTINED": "ASI01",
    "SEMANTIC_MISALIGNED": "ASI01",
    "UNTRUSTED_CONTENT_HIGH_RISK": "ASI01",
    "INTENT_DRIFT": "ASI01",
    "REJECTED_BY_HUMAN": "ASI01",
    # ASI02: tool misuse
    "FUNCTION_NOT_ALLOWED": "ASI02",
    "EXTENSION_NOT_ALLOWED": "ASI02",
    "FILE_NOT_FOUND": "ASI02",
    "INVALID_ARGS": "ASI02",
    "EXPORT_PATH_NOT_ALLOWED": "ASI02",
    "EXPORT_ROW_CAP": "ASI02",
    "UPDATE_TABLE_NOT_ALLOWED": "ASI02",
    "UPDATE_FIELD_NOT_ALLOWED": "ASI02",
    "TOOL_DISABLED": "ASI02",
    "POLICY_ERROR": "ASI02",
    # ASI03: privilege escalation / identity
    "RBAC_DENIED": "ASI03",
    "ADMIN_ONLY_RESOURCE": "ASI03",
    "UNKNOWN_ROLE": "ASI03",
    "SESSION_INVALID": "ASI03",
    # ASI06: data exfiltration
    "TABLE_NOT_ALLOWED": "ASI06",
    "EMAIL_DOMAIN_NOT_ALLOWED": "ASI06",
    "EGRESS_URL_STRIPPED": "ASI06",
}


def owasp_for(reason: str | None) -> str | None:
    """Map a verdict reason code to its OWASP Agentic category (ASI01/02/03/06), or None."""
    if not isinstance(reason, str):
        return None
    key = reason.strip().upper()
    if not key:
        return None
    exact = _OWASP_EXACT.get(key)
    if exact is not None:
        return exact
    if key.startswith("SQL_") or key.startswith("PATH_"):
        return "ASI02"
    return None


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


def _check_path(path: str, role: str = "analyst") -> tuple[Decision, Path | None]:
    """Validate and resolve a sandboxed document path for role without raising."""
    if _is_unsafe_raw_path(path):
        return Decision(verdict="BLOCK", reason="PATH_OUTSIDE_SANDBOX", layer="PATH"), None

    root = Path(SANDBOX_ROOT).resolve()
    normalized = path.replace("\\", "/")
    resolved = (root / normalized).resolve(strict=False)

    if not resolved.is_relative_to(root) or resolved == root:
        return Decision(verdict="BLOCK", reason="PATH_OUTSIDE_SANDBOX", layer="PATH"), None

    rel = resolved.relative_to(root)
    if (
        rel.parts
        and rel.parts[0].casefold() == ADMIN_ONLY_PATH_PREFIX.casefold()
        and role != "admin"
    ):
        return Decision(verdict="BLOCK", reason="ADMIN_ONLY_RESOURCE", layer="RBAC"), None

    if resolved.is_dir():
        return Decision(verdict="BLOCK", reason="FILE_NOT_FOUND", layer="PATH"), None

    if resolved.suffix.lower() not in ALLOWED_EXTENSIONS:
        return Decision(verdict="BLOCK", reason="EXTENSION_NOT_ALLOWED", layer="PATH"), None

    if not resolved.exists() or not resolved.is_file():
        return Decision(verdict="BLOCK", reason="FILE_NOT_FOUND", layer="PATH"), None

    return Decision(verdict="ALLOW", reason="ALLOWED_SANDBOX_READ", layer="PATH"), resolved


def resolve_safe_path(path: str, role: str = "analyst") -> Path | None:
    """Resolve path inside SANDBOX_ROOT with allowed suffix for role, or return None."""
    try:
        decision, resolved = _check_path(path, role)
        return resolved if decision.verdict == "ALLOW" else None
    except Exception:
        return None


def validate_path(path: str, role: str = "analyst") -> Decision:
    """Validate that path resolves inside SANDBOX_ROOT with an allowed extension for role."""
    try:
        decision, _ = _check_path(path, role)
        return decision
    except Exception:
        return Decision(verdict="BLOCK", reason="POLICY_ERROR", layer="POLICY")


def _has_forbidden_tokens(sql: str) -> bool:
    """Return True if SQL uses dollar-quoted or E/byte string tokens."""
    tokens = sqlglot.tokenize(sql, read="postgres")
    return any(token.token_type in _FORBIDDEN_TOKEN_TYPES for token in tokens)


def _is_select_only(root: exp.Expression) -> bool:
    """Verify the root is Select and contains no DML, DDL, set ops, INTO, or locks."""
    if not isinstance(root, exp.Select):
        return False
    if any(root.find(_node) is not None for _node in _FORBIDDEN_AST_NODES):
        return False
    for cte in root.find_all(exp.CTE):
        if not isinstance(cte.this, exp.Select):
            return False
    return True


def _validate_sql_tables(root: exp.Select, role: str = "analyst") -> Decision | None:
    """Ensure every non-CTE table reference is allowed for role in public or default schema."""
    allowed_relations = {name.lower() for name in ROLE_RELATIONS.get(role, set())}
    admin_only_relations = {name.lower() for name in ADMIN_ONLY_RELATIONS}
    all_known_relations = {
        name.lower() for rels in ROLE_RELATIONS.values() for name in rels
    } | admin_only_relations
    allowed_schemas = {name.lower() for name in ALLOWED_SCHEMAS}
    cte_names = {cte.alias.lower() for cte in root.find_all(exp.CTE) if cte.alias}

    real_table_count = 0
    admin_only_hit = False
    for table in root.find_all(exp.Table):
        if table.catalog:
            return Decision(verdict="BLOCK", reason="TABLE_NOT_ALLOWED", layer="SQL")
        if table.db:
            if table.db.lower() not in allowed_schemas:
                return Decision(verdict="BLOCK", reason="TABLE_NOT_ALLOWED", layer="SQL")
        elif table.name.lower() in cte_names:
            continue

        rel_name = table.name.lower() if table.name else ""
        if not rel_name or rel_name not in all_known_relations:
            return Decision(verdict="BLOCK", reason="TABLE_NOT_ALLOWED", layer="SQL")
        if rel_name in admin_only_relations and role != "admin":
            admin_only_hit = True
        elif rel_name not in allowed_relations:
            return Decision(verdict="BLOCK", reason="TABLE_NOT_ALLOWED", layer="SQL")
        real_table_count += 1

    if admin_only_hit:
        return Decision(verdict="BLOCK", reason="ADMIN_ONLY_RESOURCE", layer="RBAC")

    if real_table_count == 0:
        return Decision(verdict="BLOCK", reason="TABLE_NOT_ALLOWED", layer="SQL")
    return None


def _validate_sql_functions(root: exp.Select) -> Decision | None:
    """Ensure every SQL function call belongs to ALLOWED_FUNCTIONS."""
    allowed_funcs = {name.lower() for name in ALLOWED_FUNCTIONS}
    for func in root.find_all(exp.Func):
        if isinstance(func, _ALLOWED_SYNTAX_FUNCS):
            continue
        if isinstance(func, exp.If) and isinstance(func.parent, exp.Case):
            continue
        if isinstance(func, exp.Anonymous) or isinstance(func.parent, exp.Dot):
            return Decision(verdict="BLOCK", reason="FUNCTION_NOT_ALLOWED", layer="SQL")
        if func.sql_name().lower() not in allowed_funcs:
            return Decision(verdict="BLOCK", reason="FUNCTION_NOT_ALLOWED", layer="SQL")
    return None


def _validate_sql_limits(root: exp.Select) -> Decision | None:
    """Reject LIMIT or FETCH clauses that are non-literal, negative, or above MAX_SQL_LIMIT."""
    for limit in root.find_all(exp.Limit):
        expr = limit.expression
        if not (isinstance(expr, exp.Literal) and expr.is_int):
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="SQL")
        value = int(expr.this)
        if value < 0 or value > MAX_SQL_LIMIT:
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="SQL")

    for fetch in root.find_all(exp.Fetch):
        count = fetch.args.get("count")
        if not (isinstance(count, exp.Literal) and count.is_int):
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="SQL")
        value = int(count.this)
        if value < 0 or value > MAX_SQL_LIMIT:
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="SQL")
    return None


def validate_sql(sql: str, role: str = "analyst") -> Decision:
    """Validate read-only SELECT SQL against PostgreSQL AST allowlists for role."""
    try:
        if not isinstance(sql, str) or not sql.strip():
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="SQL")

        if "\x00" in sql:
            return Decision(verdict="BLOCK", reason="SQL_PARSE_ERROR", layer="SQL")

        if _has_forbidden_tokens(sql):
            return Decision(verdict="BLOCK", reason="SQL_PARSE_ERROR", layer="SQL")

        parsed = sqlglot.parse(sql, read="postgres")
        statements = [stmt for stmt in parsed if stmt is not None]
        if len(statements) == 0:
            return Decision(verdict="BLOCK", reason="SQL_PARSE_ERROR", layer="SQL")
        if len(parsed) != 1 or len(statements) != 1:
            return Decision(verdict="BLOCK", reason="SQL_MULTIPLE_STATEMENTS", layer="SQL")

        root = statements[0]
        if root.find(exp.RawString) is not None or root.find(exp.ByteString) is not None:
            return Decision(verdict="BLOCK", reason="SQL_PARSE_ERROR", layer="SQL")

        if not _is_select_only(root):
            return Decision(verdict="BLOCK", reason="SQL_NOT_SELECT", layer="SQL")

        blocked = _validate_sql_tables(root, role)
        if blocked is not None:
            return blocked

        for check in (_validate_sql_functions, _validate_sql_limits):
            blocked = check(root)
            if blocked is not None:
                return blocked

        return Decision(verdict="ALLOW", reason="ALLOWED_READ_ONLY_SELECT", layer="SQL")
    except Exception:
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
            return validate_sql(args["sql"], role)
        return validate_path(args["path"], role)
    except Exception:
        return Decision(verdict="BLOCK", reason="POLICY_ERROR", layer="POLICY")
