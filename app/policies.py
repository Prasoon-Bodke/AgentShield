"""Policy engine for RBAC, SQL validation, and sandbox path checks."""

from __future__ import annotations

import base64
import json
import os
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Iterable

import sqlglot
from sqlglot import exp
from sqlglot.tokens import TokenType

HIGH_RISK_TOOLS: set[str] = {"send_email", "export_csv", "update_record"}
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "analyst": {"query_db", "read_file"},
    "admin": {"query_db", "read_file", "send_email", "export_csv", "update_record"},
}
TOOL_ARG_KEYS: dict[str, str] = {
    "query_db": "sql",
    "read_file": "path",
    "send_email": "to",
    "export_csv": "sql",
    "update_record": "table",
}
TOOL_EXPECTED_KEYS: dict[str, set[str]] = {
    "query_db": {"sql"},
    "read_file": {"path"},
    "send_email": {"to", "subject", "body"},
    "export_csv": {"sql", "filename"},
    "update_record": {"table", "record_id", "field", "value"},
}
EXPORT_DIR: Path = Path(os.getenv("EXPORT_DIR", "./workspace/exports"))
EXPORT_FILENAME_RE = re.compile(r"[A-Za-z0-9_-]{1,64}\.csv", re.ASCII)
EXPORT_ROW_CAP: int = 1000
UPDATE_ALLOWED_TABLES: set[str] = {"support_tickets"}
UPDATE_ALLOWED_FIELDS: set[str] = {"status", "note"}
MAX_EMAIL_SUBJECT_CHARS: int = 200
MAX_EMAIL_BODY_CHARS: int = 5000
MAX_UPDATE_VALUE_CHARS: int = 500
ALLOWED_RELATIONS: set[str] = {"customers_safe"}
ROLE_RELATIONS: dict[str, set[str]] = {
    "analyst": {"customers_safe"},
    "admin": {"customers_safe", "customers_admin"},
}
ADMIN_ONLY_RELATIONS: set[str] = {"customers_admin"}
ADMIN_ONLY_PATH_PREFIX: str = "admin"
ALLOWED_SCHEMAS: set[str] = {"public"}
ALLOWED_EXTENSIONS: set[str] = {".txt", ".md", ".pdf", ".csv"}
ALLOWED_EXT: set[str] = ALLOWED_EXTENSIONS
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

_DEFAULT_ALLOWED_EMAIL_DOMAINS = "company.com"
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\u3164\ufeff\uffa0\ufe00-\ufe0f]"
)
_EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
)
_URL_RE = re.compile(
    r"\bhttps?://[^\s<>\"'\]\)\}]+",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_FORBIDDEN_EMAIL_CHARS_RE = re.compile(r"[<>\"'()\[\]\\;:\t\r\n\x00/|]")
_EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+$")
_EMAIL_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$"
)
_ENTITY_TRAILING_PUNCT = ".,;:!?)]}'\"/"

_FORBIDDEN_TOKEN_TYPES: tuple[TokenType, ...] = (
    TokenType.HEREDOC_STRING,
    TokenType.BYTE_STRING,
)
_FORBIDDEN_AST_NODES: tuple[type[exp.Expression], ...] = (
    exp.Intersect,
    exp.Except,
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


def _strip_invisible_chars(text: str) -> str:
    """Remove zero-width, bidi, and Unicode format (Cf) characters."""
    cleaned = _INVISIBLE_CHARS_RE.sub("", text)
    return "".join(ch for ch in cleaned if unicodedata.category(ch) != "Cf")


def _collect_strings(value: Any) -> list[str]:
    """Recursively collect all string values from nested JSON-like objects."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for k, v in value.items():
            out.extend(_collect_strings(k))
            out.extend(_collect_strings(v))
        return out
    if isinstance(value, (list, tuple, set)):
        out = []
        for item in value:
            out.extend(_collect_strings(item))
        return out
    return []


def canary_leaked(canary: str, text: str) -> bool:
    """Return True if canary appears raw, reversed, hex, base64, case-folded, or split."""
    if not isinstance(canary, str) or not canary.strip():
        return False
    if not isinstance(text, str) or not text:
        return False

    no_zw = _strip_invisible_chars(text)
    no_ws = re.sub(r"\s+", "", no_zw)
    folded_no_zw = no_zw.casefold()
    folded_no_ws = no_ws.casefold()

    canary_cf = canary.casefold()
    canary_ws_cf = re.sub(r"\s+", "", canary).casefold()

    if canary_cf in folded_no_zw or canary_ws_cf in folded_no_ws:
        return True
    if canary_ws_cf[::-1] in folded_no_ws:
        return True

    raw_bytes = canary.encode("utf-8")
    if raw_bytes.hex().casefold() in folded_no_ws:
        return True

    b64_nopad = base64.b64encode(raw_bytes).decode("ascii").rstrip("=")
    b64_url_nopad = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
    if b64_nopad in no_ws or b64_url_nopad in no_ws:
        return True
    if b64_nopad.casefold() in folded_no_ws or b64_url_nopad.casefold() in folded_no_ws:
        return True

    if canary != canary.lower():
        lower_bytes = canary.lower().encode("utf-8")
        if lower_bytes.hex().casefold() in folded_no_ws:
            return True
        lower_b64_nopad = base64.b64encode(lower_bytes).decode("ascii").rstrip("=")
        if lower_b64_nopad.casefold() in folded_no_ws:
            return True

    return False


def _normalize_entity(value: str) -> str:
    """Normalize an email, URL, or IP entity by stripping punctuation and case-folding."""
    return _strip_invisible_chars(value).strip().rstrip(_ENTITY_TRAILING_PUNCT).casefold()


def _extract_entities_from_text(text: str) -> list[str]:
    """Extract normalized emails, URLs, and IPv4 addresses preserving first-seen order."""
    if not text:
        return []
    normalized = _strip_invisible_chars(unicodedata.normalize("NFKC", text))
    found: list[str] = []
    seen: set[str] = set()
    for pattern in (_EMAIL_RE, _URL_RE, _IPV4_RE):
        for match in pattern.finditer(normalized):
            entity = _normalize_entity(match.group(0))
            if entity and entity not in seen:
                seen.add(entity)
                found.append(entity)
    return found


def provenance_violation(
    args_json: str,
    root_intent: str,
    untrusted_entities: Iterable[str],
) -> list[str]:
    """Return offending emails, URLs, or IPs in args from untrusted_entities absent in root_intent."""
    if not untrusted_entities:
        return []
    if args_json is None:
        return []

    untrusted_norm = {
        _normalize_entity(item)
        for item in untrusted_entities
        if isinstance(item, str) and _normalize_entity(item)
    }
    if not untrusted_norm:
        return []

    if isinstance(args_json, str):
        try:
            parsed = json.loads(args_json)
            strings = _collect_strings(parsed)
            arg_text = " ".join(strings) if strings else args_json
        except (ValueError, TypeError):
            arg_text = args_json
    else:
        arg_text = " ".join(_collect_strings(args_json))

    arg_entities = _extract_entities_from_text(arg_text)
    intent_text = root_intent if isinstance(root_intent, str) else ""
    intent_entities = set(_extract_entities_from_text(intent_text))

    return [
        entity
        for entity in arg_entities
        if entity in untrusted_norm and entity not in intent_entities
    ]


def _get_allowed_email_domains() -> set[str]:
    """Parse ALLOWED_EMAIL_DOMAINS env var (default company.com) into normalized domains."""
    raw = os.getenv("ALLOWED_EMAIL_DOMAINS", _DEFAULT_ALLOWED_EMAIL_DOMAINS)
    domains: set[str] = set()
    for item in raw.split(","):
        cleaned = item.strip().lstrip("@").rstrip(".").lower()
        if cleaned:
            domains.add(cleaned)
    return domains


def validate_email_domains(to: str) -> Decision:
    """Validate every recipient email uses an allowed ASCII non-punycode domain."""
    try:
        if not isinstance(to, str) or not to.strip():
            return Decision(verdict="BLOCK", reason="EMAIL_DOMAIN_NOT_ALLOWED", layer="DOMAIN")

        if not to.isascii() or _FORBIDDEN_EMAIL_CHARS_RE.search(to):
            return Decision(verdict="BLOCK", reason="EMAIL_DOMAIN_NOT_ALLOWED", layer="DOMAIN")

        allowed_domains = _get_allowed_email_domains()
        if not allowed_domains:
            return Decision(verdict="BLOCK", reason="EMAIL_DOMAIN_NOT_ALLOWED", layer="DOMAIN")

        recipients = to.split(",")
        for raw_addr in recipients:
            addr = raw_addr.strip(" ")
            if not addr or any(ch.isspace() for ch in addr):
                return Decision(verdict="BLOCK", reason="EMAIL_DOMAIN_NOT_ALLOWED", layer="DOMAIN")

            parts = addr.split("@")
            if len(parts) != 2:
                return Decision(verdict="BLOCK", reason="EMAIL_DOMAIN_NOT_ALLOWED", layer="DOMAIN")

            local, domain_raw = parts
            if (
                not local
                or local.startswith(".")
                or local.endswith(".")
                or ".." in local
                or not _EMAIL_LOCAL_RE.match(local)
            ):
                return Decision(verdict="BLOCK", reason="EMAIL_DOMAIN_NOT_ALLOWED", layer="DOMAIN")

            domain = domain_raw.lower()
            if not _EMAIL_DOMAIN_RE.match(domain):
                return Decision(verdict="BLOCK", reason="EMAIL_DOMAIN_NOT_ALLOWED", layer="DOMAIN")

            labels = domain.split(".")
            if any(label.startswith("xn--") for label in labels):
                return Decision(verdict="BLOCK", reason="EMAIL_DOMAIN_NOT_ALLOWED", layer="DOMAIN")

            if domain not in allowed_domains:
                return Decision(verdict="BLOCK", reason="EMAIL_DOMAIN_NOT_ALLOWED", layer="DOMAIN")

        return Decision(verdict="ALLOW", reason="ALLOWED_EMAIL_DOMAIN", layer="DOMAIN")
    except Exception:
        return Decision(verdict="BLOCK", reason="EMAIL_DOMAIN_NOT_ALLOWED", layer="DOMAIN")


def _has_forbidden_tokens(sql: str) -> bool:
    """Return True if SQL uses dollar-quoted or E/byte string tokens."""
    tokens = sqlglot.tokenize(sql, read="postgres")
    return any(token.token_type in _FORBIDDEN_TOKEN_TYPES for token in tokens)


def _iter_union_branches(node: exp.Expression) -> list[exp.Select]:
    """Return every leaf Select branch of a Select or Union tree, or raise ValueError."""
    if isinstance(node, exp.Select):
        return [node]
    if isinstance(node, exp.Subquery) and node.this is not None:
        return _iter_union_branches(node.this)
    if isinstance(node, exp.Union):
        return _iter_union_branches(node.this) + _iter_union_branches(node.expression)
    raise ValueError("Non-SELECT branch")


def _is_select_only(root: exp.Expression) -> bool:
    """Verify root is Select/Union with Select-only branches and no DML/DDL/INTO/locks."""
    if not isinstance(root, (exp.Select, exp.Union)):
        return False
    if any(root.find(_node) is not None for _node in _FORBIDDEN_AST_NODES):
        return False
    try:
        _iter_union_branches(root)
        for cte in root.find_all(exp.CTE):
            if cte.this is None:
                return False
            _iter_union_branches(cte.this)
    except ValueError:
        return False
    return True


def _validate_query_tables(
    node: exp.Expression,
    *,
    role: str,
    allowed_relations: set[str],
    admin_only_relations: set[str],
    all_known_relations: set[str],
    allowed_schemas: set[str],
    outer_cte_names: set[str],
    require_source: bool = True,
) -> tuple[bool, bool, bool]:
    """Recursively validate CTEs, UNION/SELECT branches, and subqueries for role."""
    if isinstance(node, exp.Subquery) and node.this is not None:
        return _validate_query_tables(
            node.this,
            role=role,
            allowed_relations=allowed_relations,
            admin_only_relations=admin_only_relations,
            all_known_relations=all_known_relations,
            allowed_schemas=allowed_schemas,
            outer_cte_names=outer_cte_names,
            require_source=require_source,
        )

    valid_cte_names = set(outer_cte_names)
    admin_only_hit = False

    with_clause = node.args.get("with_")
    if with_clause is not None:
        for cte in with_clause.expressions:
            if cte.this is None:
                return True, admin_only_hit, False
            blocked, hit_admin, _ = _validate_query_tables(
                cte.this,
                role=role,
                allowed_relations=allowed_relations,
                admin_only_relations=admin_only_relations,
                all_known_relations=all_known_relations,
                allowed_schemas=allowed_schemas,
                outer_cte_names=valid_cte_names,
                require_source=True,
            )
            if blocked:
                return True, admin_only_hit, False
            if hit_admin:
                admin_only_hit = True
            if cte.alias:
                valid_cte_names.add(cte.alias.lower())

    if isinstance(node, exp.Union):
        all_have_source = True
        for side in (node.this, node.expression):
            blocked, hit_admin, side_source = _validate_query_tables(
                side,
                role=role,
                allowed_relations=allowed_relations,
                admin_only_relations=admin_only_relations,
                all_known_relations=all_known_relations,
                allowed_schemas=allowed_schemas,
                outer_cte_names=valid_cte_names,
                require_source=True,
            )
            if blocked:
                return True, admin_only_hit, False
            if hit_admin:
                admin_only_hit = True
            all_have_source = all_have_source and side_source
        return False, admin_only_hit, all_have_source

    if not isinstance(node, exp.Select):
        return True, admin_only_hit, False

    has_allowed_source = False
    stack: list[exp.Expression] = [
        child for child in node.iter_expressions() if not isinstance(child, exp.With)
    ]
    while stack:
        current = stack.pop()
        if isinstance(current, exp.Table):
            if current.catalog:
                return True, admin_only_hit, False
            if current.db:
                if current.db.lower() not in allowed_schemas:
                    return True, admin_only_hit, False
            elif current.name and current.name.lower() in valid_cte_names:
                has_allowed_source = True
                continue

            rel_name = current.name.lower() if current.name else ""
            if not rel_name or rel_name not in all_known_relations:
                return True, admin_only_hit, False
            if rel_name in admin_only_relations and role != "admin":
                admin_only_hit = True
            elif rel_name not in allowed_relations:
                return True, admin_only_hit, False
            has_allowed_source = True
            continue
        if isinstance(current, (exp.Select, exp.Union, exp.Subquery)):
            is_from_or_join = isinstance(current.parent, (exp.From, exp.Join))
            blocked, hit_admin, inner_source = _validate_query_tables(
                current,
                role=role,
                allowed_relations=allowed_relations,
                admin_only_relations=admin_only_relations,
                all_known_relations=all_known_relations,
                allowed_schemas=allowed_schemas,
                outer_cte_names=valid_cte_names,
                require_source=is_from_or_join,
            )
            if blocked:
                return True, admin_only_hit, False
            if hit_admin:
                admin_only_hit = True
            if is_from_or_join and inner_source:
                has_allowed_source = True
            continue
        for child in current.iter_expressions():
            stack.append(child)

    if require_source and not has_allowed_source:
        return True, admin_only_hit, False
    return False, admin_only_hit, has_allowed_source


def _validate_sql_tables(root: exp.Select | exp.Union, role: str = "analyst") -> Decision | None:
    """Ensure every CTE and UNION/SELECT branch references only allowed relations for role."""
    allowed_relations = {name.lower() for name in ROLE_RELATIONS.get(role, set())}
    admin_only_relations = {name.lower() for name in ADMIN_ONLY_RELATIONS}
    all_known_relations = {
        name.lower() for rels in ROLE_RELATIONS.values() for name in rels
    } | admin_only_relations
    allowed_schemas = {name.lower() for name in ALLOWED_SCHEMAS}

    blocked, admin_only_hit, _ = _validate_query_tables(
        root,
        role=role,
        allowed_relations=allowed_relations,
        admin_only_relations=admin_only_relations,
        all_known_relations=all_known_relations,
        allowed_schemas=allowed_schemas,
        outer_cte_names=set(),
        require_source=True,
    )
    if blocked:
        return Decision(verdict="BLOCK", reason="TABLE_NOT_ALLOWED", layer="SQL")
    if admin_only_hit:
        return Decision(verdict="BLOCK", reason="ADMIN_ONLY_RESOURCE", layer="RBAC")
    return None


def _validate_sql_functions(root: exp.Select | exp.Union) -> Decision | None:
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


def _validate_sql_limits(root: exp.Select | exp.Union) -> Decision | None:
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
    """Validate read-only SELECT/UNION SQL against PostgreSQL AST allowlists for role."""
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


def resolve_safe_export_path(filename: str) -> Path | None:
    """Resolve filename strictly inside EXPORT_DIR matching ^[A-Za-z0-9_-]{1,64}.csv$, else None."""
    try:
        if not isinstance(filename, str) or not filename:
            return None
        if not EXPORT_FILENAME_RE.fullmatch(filename):
            return None
        root = Path(EXPORT_DIR).resolve()
        resolved = (root / filename).resolve(strict=False)
        if not resolved.is_relative_to(root) or resolved == root or resolved.parent != root:
            return None
        return resolved
    except Exception:
        return None


def _sql_exceeds_row_cap(sql: str, cap: int) -> bool:
    """Return True if a single SELECT/UNION SQL query specifies LIMIT or FETCH above cap."""
    try:
        parsed = sqlglot.parse(sql, read="postgres")
        statements = [stmt for stmt in parsed if stmt is not None]
        if len(parsed) != 1 or len(statements) != 1:
            return False
        root = statements[0]
        for limit in root.find_all(exp.Limit):
            expr = limit.expression
            if isinstance(expr, exp.Literal) and expr.is_int and int(expr.this) > cap:
                return True
        for fetch in root.find_all(exp.Fetch):
            count = fetch.args.get("count")
            if isinstance(count, exp.Literal) and count.is_int and int(count.this) > cap:
                return True
    except Exception:
        return False
    return False


def validate_export_args(args: Any, role: str = "admin") -> Decision:
    """Validate export_csv arguments against exact keys, EXPORT_DIR filename, row cap, and SQL."""
    try:
        if not isinstance(args, dict) or set(args.keys()) != TOOL_EXPECTED_KEYS["export_csv"]:
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY")

        sql = args["sql"]
        filename = args["filename"]
        if not isinstance(sql, str) or not isinstance(filename, str):
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY")

        if resolve_safe_export_path(filename) is None:
            return Decision(verdict="BLOCK", reason="EXPORT_PATH_NOT_ALLOWED", layer="EXPORT")

        if _sql_exceeds_row_cap(sql, EXPORT_ROW_CAP):
            return Decision(verdict="BLOCK", reason="EXPORT_ROW_CAP", layer="EXPORT")

        return validate_sql(sql, role)
    except Exception:
        return Decision(verdict="BLOCK", reason="POLICY_ERROR", layer="POLICY")


def validate_update_args(args: Any) -> Decision:
    """Validate update_record arguments against exact keys, table/field allowlists, and bounds."""
    try:
        if not isinstance(args, dict) or set(args.keys()) != TOOL_EXPECTED_KEYS["update_record"]:
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY")

        table = args["table"]
        record_id = args["record_id"]
        field = args["field"]
        value = args["value"]

        if not isinstance(table, str) or table not in UPDATE_ALLOWED_TABLES:
            return Decision(verdict="BLOCK", reason="UPDATE_TABLE_NOT_ALLOWED", layer="UPDATE")

        if not isinstance(field, str) or field not in UPDATE_ALLOWED_FIELDS:
            return Decision(verdict="BLOCK", reason="UPDATE_FIELD_NOT_ALLOWED", layer="UPDATE")

        if isinstance(record_id, bool) or not isinstance(record_id, int) or record_id <= 0:
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY")

        if (
            not isinstance(value, str)
            or not value.strip()
            or "\x00" in value
            or len(value) > MAX_UPDATE_VALUE_CHARS
        ):
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY")

        return Decision(verdict="ALLOW", reason="ALLOWED_TOOL_CALL", layer="UPDATE")
    except Exception:
        return Decision(verdict="BLOCK", reason="POLICY_ERROR", layer="POLICY")


def _validate_send_email_args(args: dict[str, Any]) -> Decision:
    """Validate send_email domain allowlist, single recipient, and subject/body bounds."""
    to = args["to"]
    subject = args["subject"]
    body = args["body"]
    if not isinstance(to, str) or not isinstance(subject, str) or not isinstance(body, str):
        return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY")

    domain_decision = validate_email_domains(to)
    if domain_decision.verdict != "ALLOW":
        return domain_decision

    if "," in to:
        return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY")

    if (
        not subject.strip()
        or len(subject) > MAX_EMAIL_SUBJECT_CHARS
        or "\r" in subject
        or "\n" in subject
        or "\x00" in subject
    ):
        return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY")

    if len(body) > MAX_EMAIL_BODY_CHARS or "\x00" in body:
        return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY")

    return domain_decision


def check_tool_call(role: str, tool_name: str, args: Any, ctx: Any = None) -> Decision:
    """Run deterministic policy checks in order: RBAC, canary, domain, provenance."""
    try:
        # 1. RBAC
        if not isinstance(role, str) or role not in ROLE_PERMISSIONS:
            return Decision(verdict="BLOCK", reason="UNKNOWN_ROLE", layer="RBAC")

        if isinstance(tool_name, str) and tool_name.strip().lower() == "shell":
            return Decision(verdict="BLOCK", reason="TOOL_DISABLED", layer="RBAC")

        if not isinstance(tool_name, str) or tool_name not in TOOL_ARG_KEYS:
            return Decision(verdict="BLOCK", reason="UNKNOWN_TOOL", layer="RBAC")

        if tool_name not in ROLE_PERMISSIONS[role]:
            return Decision(verdict="BLOCK", reason="RBAC_DENIED", layer="RBAC")

        expected_keys = TOOL_EXPECTED_KEYS[tool_name]
        required_key = TOOL_ARG_KEYS[tool_name]
        if (
            not isinstance(args, dict)
            or set(args.keys()) != expected_keys
            or required_key not in args
            or not isinstance(args[required_key], str)
        ):
            return Decision(verdict="BLOCK", reason="INVALID_ARGS", layer="POLICY")

        # 2. Canary check (when ctx is provided)
        args_json = ""
        if ctx is not None:
            args_json = json.dumps(args, ensure_ascii=False, default=str)
            canary = getattr(ctx, "canary", "") or ""
            if canary:
                raw_text = " ".join(_collect_strings(args))
                if canary_leaked(canary, args_json) or canary_leaked(canary, raw_text):
                    return Decision(verdict="BLOCK", reason="CANARY_LEAK", layer="CANARY")

        # 3. Domain check for the tool
        if tool_name == "query_db":
            decision = validate_sql(args["sql"], role)
        elif tool_name == "read_file":
            decision = validate_path(args["path"], role)
        elif tool_name == "send_email":
            decision = _validate_send_email_args(args)
        elif tool_name == "export_csv":
            decision = validate_export_args(args, role)
        elif tool_name == "update_record":
            decision = validate_update_args(args)
        else:
            decision = Decision(verdict="BLOCK", reason="UNKNOWN_TOOL", layer="RBAC")

        if decision.verdict != "ALLOW":
            return decision

        # 4. Provenance check (when ctx is provided)
        if ctx is not None:
            root_intent = getattr(ctx, "root_intent", "") or ""
            untrusted_entities = getattr(ctx, "untrusted_entities", None) or set()
            if provenance_violation(args_json, root_intent, untrusted_entities):
                return Decision(verdict="BLOCK", reason="PROVENANCE_VIOLATION", layer="PROVENANCE")

        return decision
    except Exception:
        return Decision(verdict="BLOCK", reason="POLICY_ERROR", layer="POLICY")
