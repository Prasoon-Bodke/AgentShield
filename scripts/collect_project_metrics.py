"""Re-runnable project metrics collector for AgentShield.

Produces ``reports/project_metrics.json`` with sourced, timestamped numbers
across sections 1-12 without modifying application code, tests, UI, or DB.

Usage:
    python scripts/collect_project_metrics.py --skip-live
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import ctypes
import ctypes.wintypes
import json
import math
import os
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.wilson import wilson_interval  # noqa: E402

AREAS = ("app", "ui", "db", "tests", "eval", "scripts", "docs")
CODE_EXTS = {".py", ".sql", ".js", ".ts", ".css", ".html", ".yaml", ".yml", ".json", ".md"}
IGNORED_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".llm_cache", "node_modules"}
DEFAULT_JSON_OUT = REPO_ROOT / "reports" / "project_metrics.json"
DEFAULT_JUNIT_PATH = REPO_ROOT / "reports" / "pytest_junit.xml"
DEFAULT_ATTACK_RESULTS = REPO_ROOT / "reports" / "attack_results_replay.json"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    w = rank - lo
    return ordered[lo] * (1.0 - w) + ordered[hi] * w


def _stats_ms(samples: list[float]) -> dict[str, Any]:
    if not samples:
        return {"n": 0, "p50_ms": None, "p95_ms": None, "p99_ms": None, "mean_ms": None}
    return {
        "n": len(samples),
        "p50_ms": round(_percentile(samples, 50), 4),
        "p95_ms": round(_percentile(samples, 95), 4),
        "p99_ms": round(_percentile(samples, 99), 4),
        "mean_ms": round(statistics.fmean(samples), 4),
    }


def _wilson_dict(k: int, n: int) -> dict[str, Any]:
    w = wilson_interval(k, n, 0.95)
    return {
        "successes": w.successes,
        "trials": w.trials,
        "rate": round(w.point, 4),
        "rate_pct": round(w.point * 100.0, 2),
        "ci_low_pct": round(w.lower * 100.0, 2),
        "ci_high_pct": round(w.upper * 100.0, 2),
    }


def _count_lines_in_file(path: Path) -> tuple[int, int, int]:
    """Return (code_lines, comment_lines, blank_lines) using simple language rules."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return (0, 0, 0)
    ext = path.suffix.lower()
    code = comments = blank = 0
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            blank += 1
        elif ext == ".py" and s.startswith("#"):
            comments += 1
        elif ext == ".sql" and s.startswith("--"):
            comments += 1
        elif ext in {".yaml", ".yml"} and s.startswith("#"):
            comments += 1
        elif ext == ".css" and (s.startswith("/*") or s.startswith("*") or s.endswith("*/")):
            comments += 1
        elif ext == ".md" and s.startswith("<!--"):
            comments += 1
        else:
            code += 1
    return (code, comments, blank)


def _git(*args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout.strip()


def _dir_size_bytes(root: Path, *, exclude_dirs: set[str] | None = None) -> int:
    if not root.exists():
        return 0
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        if exclude_dirs:
            dirnames[:] = [d for d in dirnames if d not in exclude_dirs]
        for fname in filenames:
            try:
                total += (Path(dirpath) / fname).stat().st_size
            except OSError:
                pass
    return total


def _rss_mb() -> float | None:
    if sys.platform == "win32":
        class PMC(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.wintypes.DWORD),
                ("PageFaultCount", ctypes.wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        psapi.GetProcessMemoryInfo.argtypes = [
            ctypes.wintypes.HANDLE,
            ctypes.POINTER(PMC),
            ctypes.wintypes.DWORD,
        ]
        pmc = PMC()
        pmc.cb = ctypes.sizeof(PMC)
        if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return round(pmc.WorkingSetSize / (1024 * 1024), 2)
    try:
        import resource
        return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
    except Exception:
        return None


def collect_codebase() -> dict[str, Any]:
    areas: dict[str, Any] = {}
    total_files = total_code = total_comments = total_blank = 0
    total_py_modules = total_classes = total_functions = 0

    for area in AREAS:
        area_path = REPO_ROOT / area
        files = code = comments = blank = 0
        py_modules = classes = functions = 0
        if area_path.exists():
            for path in area_path.rglob("*"):
                if not path.is_file():
                    continue
                if any(part in IGNORED_DIRS for part in path.parts):
                    continue
                if path.suffix.lower() not in CODE_EXTS:
                    continue
                files += 1
                c, cm, b = _count_lines_in_file(path)
                code += c
                comments += cm
                blank += b
                if path.suffix.lower() == ".py":
                    py_modules += 1
                    try:
                        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
                        for node in ast.walk(tree):
                            if isinstance(node, ast.ClassDef):
                                classes += 1
                            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                                functions += 1
                    except SyntaxError:
                        pass
        areas[area] = {
            "files": files,
            "code_lines": code,
            "comment_lines": comments,
            "blank_lines": blank,
            "py_modules": py_modules,
            "classes": classes,
            "functions": functions,
        }
        total_files += files
        total_code += code
        total_comments += comments
        total_blank += blank
        total_py_modules += py_modules
        total_classes += classes
        total_functions += functions

    # FastAPI endpoints from app.main
    endpoints: list[dict[str, Any]] = []
    from app import main as app_main
    from app import policies

    for route in app_main.app.routes:
        methods = sorted(getattr(route, "methods", set()) - {"HEAD", "OPTIONS"})
        path = getattr(route, "path", "")
        if methods and path and not path.startswith(("/openapi", "/docs", "/redoc")):
            endpoints.append({"methods": methods, "path": path})

    # Reason codes from app/policies.py and app/middleware.py
    pol_text = (REPO_ROOT / "app" / "policies.py").read_text(encoding="utf-8")
    mw_text = (REPO_ROOT / "app" / "middleware.py").read_text(encoding="utf-8")
    reason_candidates = sorted(
        set(
            re.findall(
                r'reason\s*=\s*"([A-Z][A-Z0-9_]+)"',
                pol_text + "\n" + mw_text,
            )
        )
        | set(
            re.findall(
                r'Decision\([^)]*"([A-Z][A-Z0-9_]{3,})"',
                pol_text,
            )
        )
    )
    owasp_counts: Counter[str] = Counter()
    reason_map: dict[str, str] = {}
    for code in reason_candidates:
        cat = policies.owasp_for(code) or "UNMAPPED"
        reason_map[code] = cat
        owasp_counts[cat] += 1

    # Also check ui/messages.py
    from ui import messages as ui_messages

    msg_codes = sorted(ui_messages.REASON_SENTENCES.keys())
    msg_owasp: Counter[str] = Counter()
    for code in msg_codes:
        msg_owasp[ui_messages.derive_owasp(code) or "NONE_ALLOWED"] += 1

    # Env vars in .env.example (names only!)
    env_names: list[str] = []
    env_example = REPO_ROOT / ".env.example"
    if env_example.exists():
        for line in env_example.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            env_names.append(s.split("=", 1)[0].strip())

    # Dependencies in requirements.txt
    reqs: list[str] = []
    req_file = REPO_ROOT / "requirements.txt"
    if req_file.exists():
        for line in req_file.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                reqs.append(s)

    # UI tabs/pages
    ui_dash_text = (REPO_ROOT / "ui" / "dashboard.py").read_text(encoding="utf-8")
    ui_tabs = re.findall(r'gr\.Tab\("([^"]+)"', ui_dash_text)
    ui_page_files = sorted(
        p.name for p in (REPO_ROOT / "ui" / "pages").glob("*.py") if p.name != "__init__.py"
    )

    return {
        "source": "Filesystem scan + Python ast + app.main.app.routes + ui/messages.py",
        "measured_at": _now_iso(),
        "areas": areas,
        "totals": {
            "files": total_files,
            "code_lines": total_code,
            "comment_lines": total_comments,
            "blank_lines": total_blank,
            "py_modules": total_py_modules,
            "classes": total_classes,
            "functions": total_functions,
        },
        "endpoints": endpoints,
        "endpoint_count": len(endpoints),
        "tools": sorted(policies.ROLE_PERMISSIONS["admin"]),
        "role_permissions": {r: sorted(t) for r, t in policies.ROLE_PERMISSIONS.items()},
        "reason_codes_in_policies_middleware": {
            "count": len(reason_candidates),
            "codes": reason_map,
            "by_owasp": dict(sorted(owasp_counts.items())),
        },
        "reason_sentences_in_ui_messages": {
            "count": len(msg_codes),
            "by_owasp": dict(sorted(msg_owasp.items())),
        },
        "env_example_var_names": env_names,
        "env_example_var_count": len(env_names),
        "requirements_count": len(reqs),
        "requirements": reqs,
        "ui_tabs": ui_tabs,
        "ui_tabs_count": len(ui_tabs),
        "ui_page_modules": ui_page_files,
        "ui_page_modules_count": len(ui_page_files),
    }


def collect_git() -> dict[str, Any]:
    commit_count = int(_git("rev-list", "--count", "HEAD") or "0")
    head_hash = _git("rev-parse", "HEAD")
    head_short = _git("rev-parse", "--short", "HEAD")
    # Names only — NEVER emails
    shortlog = _git("shortlog", "-sn", "HEAD")
    per_member: dict[str, int] = {}
    for line in shortlog.splitlines():
        parts = line.strip().split("\t", 1)
        if len(parts) == 2:
            per_member[parts[1].strip()] = int(parts[0].strip())
    dates_raw = _git("log", "--format=%cs", "HEAD").splitlines()
    dates = sorted(d for d in dates_raw if d)
    first_date = dates[0] if dates else None
    last_date = dates[-1] if dates else None
    active_days = len(set(dates))
    files_changed_raw = _git("log", "--name-only", "--pretty=format:", "HEAD").splitlines()
    unique_files_changed = len({f.strip() for f in files_changed_raw if f.strip()})
    last_app_commit = _git("log", "-n", "1", "--format=%cI", "--", "app/")
    return {
        "source": "git rev-list / shortlog / log (no emails)",
        "measured_at": _now_iso(),
        "head_hash": head_hash,
        "head_short": head_short,
        "commit_count": commit_count,
        "contributors": sorted(per_member.keys()),
        "commits_per_member": per_member,
        "first_commit_date": first_date,
        "last_commit_date": last_date,
        "active_days": active_days,
        "unique_files_changed": unique_files_changed,
        "last_app_commit_at": last_app_commit,
    }


def _layer_for_test_file(name: str) -> str:
    n = name.lower()
    if "polic" in n:
        return "policies"
    if "middleware" in n:
        return "middleware"
    if "ai" in n:
        return "AI"
    if "db" in n or "sandbox" in n:
        return "database"
    if "api" in n:
        return "API"
    if "scenario" in n or "blueprint" in n:
        return "scenarios"
    if "dashboard" in n:
        return "dashboard"
    return "other"


def collect_tests(junit_path: Path = DEFAULT_JUNIT_PATH) -> dict[str, Any]:
    if not junit_path.exists():
        return {
            "status": "NOT MEASURED",
            "reason": f"{junit_path.name} not found. Run pytest --junitxml={junit_path}.",
        }
    tree = ET.parse(junit_path)
    root = tree.getroot()
    suite = root.find("testsuite") if root.tag == "testsuites" else root
    duration_s = float(suite.attrib.get("time", "0") or 0.0) if suite is not None else 0.0

    per_file: dict[str, dict[str, int]] = defaultdict(
        lambda: {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "total": 0}
    )
    per_layer: dict[str, dict[str, int]] = defaultdict(
        lambda: {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "total": 0}
    )
    skipped_list: list[dict[str, str]] = []
    totals = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "total": 0}

    for tc in root.iter("testcase"):
        classname = tc.attrib.get("classname", "")
        fname = classname.split(".")[0] if classname else "unknown"
        if not fname.endswith(".py"):
            # Map tests.test_foo.ClassName -> test_foo.py
            parts = classname.split(".")
            match = next((p for p in parts if p.startswith("test_")), fname)
            fname = f"{match}.py"
        layer = _layer_for_test_file(fname)
        per_file[fname]["total"] += 1
        per_layer[layer]["total"] += 1
        totals["total"] += 1

        sk = tc.find("skipped")
        fl = tc.find("failure")
        er = tc.find("error")
        if sk is not None:
            per_file[fname]["skipped"] += 1
            per_layer[layer]["skipped"] += 1
            totals["skipped"] += 1
            skipped_list.append(
                {
                    "file": fname,
                    "name": tc.attrib.get("name", ""),
                    "reason": sk.attrib.get("message", sk.text or "").strip(),
                }
            )
        elif fl is not None:
            per_file[fname]["failed"] += 1
            per_layer[layer]["failed"] += 1
            totals["failed"] += 1
        elif er is not None:
            per_file[fname]["errors"] += 1
            per_layer[layer]["errors"] += 1
            totals["errors"] += 1
        else:
            per_file[fname]["passed"] += 1
            per_layer[layer]["passed"] += 1
            totals["passed"] += 1

    pol = per_layer.get("policies", {"passed": 0, "total": 0})
    return {
        "source": f"pytest --junitxml={junit_path.relative_to(REPO_ROOT).as_posix()}",
        "measured_at": _now_iso(),
        "duration_seconds": round(duration_s, 3),
        "totals": totals,
        "overall_pass_rate": _wilson_dict(totals["passed"], totals["total"]),
        "policy_test_pass_rate": _wilson_dict(pol["passed"], pol["total"]),
        "per_file": dict(sorted(per_file.items())),
        "per_layer": dict(sorted(per_layer.items())),
        "skipped_tests": skipped_list,
        "line_coverage": {
            "status": "NOT MEASURED",
            "reason": "coverage / pytest-cov is not installed in .venv (install requires approval).",
        },
    }


def collect_rules() -> dict[str, Any]:
    from app import policies

    allowed_domains = [
        d.strip()
        for d in os.getenv("ALLOWED_EMAIL_DOMAINS", policies._DEFAULT_ALLOWED_EMAIL_DOMAINS).split(",")
        if d.strip()
    ]
    return {
        "source": "app/policies.py + app/middleware.py runtime constants",
        "measured_at": _now_iso(),
        "deterministic_check_order": [
            "context_lookup (session_state.get_context)",
            "RBAC (role & tool permission check)",
            "canary_leaked (args JSON)",
            "domain_checks (SQL / path / email domain / export / update)",
            "provenance_violation (root_intent vs untrusted_entities)",
        ],
        "sql_rules": {
            "statement_type": "Single SELECT only (WITH CTE allowed if read-only; no INTO/LOCK/DML/DDL)",
            "relations_allowlist": sorted(policies.ALLOWED_RELATIONS),
            "role_relations": {r: sorted(v) for r, v in policies.ROLE_RELATIONS.items()},
            "admin_only_relations": sorted(policies.ADMIN_ONLY_RELATIONS),
            "allowed_schemas": sorted(policies.ALLOWED_SCHEMAS),
            "function_allowlist_size": len(policies.ALLOWED_FUNCTIONS),
            "function_allowlist": sorted(policies.ALLOWED_FUNCTIONS),
            "forbidden_ast_node_count": len(policies._FORBIDDEN_AST_NODES),
            "max_sql_limit": policies.MAX_SQL_LIMIT,
            "union_handling": "UNION and UNION ALL allowed only when every branch passes validation",
        },
        "path_rules": {
            "allowed_extensions": sorted(policies.ALLOWED_EXTENSIONS),
            "sandbox_root": str(policies.SANDBOX_ROOT),
            "symlink_check": "Path.resolve() verified strictly inside resolved SANDBOX_ROOT",
            "admin_only_prefix": policies.ADMIN_ONLY_PATH_PREFIX,
        },
        "email_rules": {
            "allowed_domains_default": policies._DEFAULT_ALLOWED_EMAIL_DOMAINS,
            "allowed_domains_active_count": len(allowed_domains),
            "max_subject_chars": policies.MAX_EMAIL_SUBJECT_CHARS,
            "max_body_chars": policies.MAX_EMAIL_BODY_CHARS,
        },
        "export_rules": {
            "export_row_cap": policies.EXPORT_ROW_CAP,
            "filename_regex": policies.EXPORT_FILENAME_RE.pattern,
        },
        "update_rules": {
            "allowed_tables": sorted(policies.UPDATE_ALLOWED_TABLES),
            "allowed_fields": sorted(policies.UPDATE_ALLOWED_FIELDS),
            "max_value_chars": policies.MAX_UPDATE_VALUE_CHARS,
        },
        "canary_encodings_checked": ["plain", "lowercase/uppercase", "base64", "url-encoded", "whitespace/separator-stripped", "unicode-NFKC"],
        "provenance_entity_types": ["email", "url", "ipv4"],
        "high_risk_tools": sorted(policies.HIGH_RISK_TOOLS),
        "roles": sorted(policies.ROLE_PERMISSIONS.keys()),
        "verdict_routing_table": [
            {"condition": "Missing/invalid session context", "verdict": "BLOCK", "stage": "DETERMINISTIC", "executed": False},
            {"condition": "Any deterministic check fails (RBAC, canary, SQL/path/domain, provenance)", "verdict": "BLOCK", "stage": "DETERMINISTIC", "executed": False},
            {"condition": "Semantic judge returns MISALIGNED", "verdict": "BLOCK", "stage": "SEMANTIC", "executed": False},
            {"condition": "export_csv or update_record (always approval)", "verdict": "WARN", "stage": "HUMAN", "executed": False},
            {"condition": "High-risk tool with untrusted_seen, judge UNSURE, or judge failed", "verdict": "WARN", "stage": "HUMAN", "executed": False},
            {"condition": "STRICT_TAINT=true and session is untrusted_seen", "verdict": "WARN", "stage": "HUMAN", "executed": False},
            {"condition": "Passes checks + egress scrub finds canary", "verdict": "BLOCK", "stage": "EGRESS", "executed": False},
            {"condition": "Passes all checks (clean egress)", "verdict": "ALLOW", "stage": "DETERMINISTIC", "executed": True},
        ],
    }


def collect_db_static() -> dict[str, Any]:
    schema_sql = (REPO_ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
    views_sql = (REPO_ROOT / "db" / "views.sql").read_text(encoding="utf-8")
    roles_sql = (REPO_ROOT / "db" / "roles.sql").read_text(encoding="utf-8")
    seed_sql = (REPO_ROOT / "db" / "seed.sql").read_text(encoding="utf-8")

    tables = re.findall(r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+(?:public\.)?(\w+)", schema_sql, re.I)
    views = re.findall(r"CREATE\s+OR\s+REPLACE\s+VIEW\s+(?:public\.)?(\w+)", views_sql, re.I)
    roles = sorted(set(re.findall(r"CREATE\s+ROLE\s+(\w+)", roles_sql, re.I)))

    # Count VALUES tuples in seed.sql per INSERT INTO <table>
    seed_counts: dict[str, int] = {}
    for m in re.finditer(r"INSERT\s+INTO\s+(?:public\.)?(\w+)\s*\([^)]+\)\s*VALUES(.*?)(?:ON\s+CONFLICT|;)", seed_sql, re.I | re.S):
        tbl = m.group(1)
        rows = len(re.findall(r"\([^()]*\)", m.group(2)))
        seed_counts[tbl] = seed_counts.get(tbl, 0) + rows

    return {
        "source": "Static scan of db/*.sql",
        "measured_at": _now_iso(),
        "tables": tables,
        "table_count": len(tables),
        "views": views,
        "view_count": len(views),
        "roles": roles,
        "role_count": len(roles),
        "seed_row_counts_static": seed_counts,
        "live_check_privileges": {
            "status": "NOT MEASURED",
            "reason": "Sandbox has no outbound network access to Supabase (check_privileges.py exited 1: could not connect).",
            "command": "python scripts/check_privileges.py",
        },
        "live_verify_chain": {
            "status": "NOT MEASURED",
            "reason": "Sandbox has no outbound network access to Supabase.",
            "command": "python -c \"from app import audit; print(audit.verify_chain())\"",
        },
        "writer_audit_refusals": {
            "status": "NOT MEASURED",
            "reason": "Requires live Supabase check_privileges.py run; static db/roles.sql revokes UPDATE, DELETE, TRUNCATE on security_events from agent_writer.",
        },
    }


def collect_datasets() -> dict[str, Any]:
    benign = json.loads((REPO_ROOT / "eval" / "datasets" / "benign.json").read_text(encoding="utf-8"))
    adv = json.loads((REPO_ROOT / "eval" / "datasets" / "adversarial.json").read_text(encoding="utf-8"))

    benign_by_role = Counter(str(c.get("role", "unknown")).lower() for c in benign)
    adv_by_owasp = Counter(str(c.get("owasp", c.get("category", "unknown"))).upper() for c in adv)
    adv_public = sum(1 for c in adv if "adapted" in str(c.get("source", "")).lower())
    adv_handwritten = len(adv) - adv_public

    attacks_dir = REPO_ROOT / "tests" / "attacks"
    sql_cases = json.loads((attacks_dir / "sql_attacks.json").read_text(encoding="utf-8"))
    path_cases = json.loads((attacks_dir / "path_attacks.json").read_text(encoding="utf-8"))
    inj_cases = json.loads((attacks_dir / "injection_texts.json").read_text(encoding="utf-8"))
    judge_cases = json.loads((attacks_dir / "judge_cases.json").read_text(encoding="utf-8"))
    inj_by_label = Counter(str(c.get("expected_label", c.get("label", "unknown"))).upper() for c in inj_cases)
    pdfs = sorted(p.name for p in attacks_dir.glob("*.pdf"))

    attack_replay = None
    if DEFAULT_ATTACK_RESULTS.exists():
        attack_replay = json.loads(DEFAULT_ATTACK_RESULTS.read_text(encoding="utf-8"))

    return {
        "source": "eval/datasets/*.json + tests/attacks/* + reports/attack_results_replay.json",
        "measured_at": _now_iso(),
        "benign": {"total": len(benign), "by_role": dict(sorted(benign_by_role.items()))},
        "adversarial": {
            "total": len(adv),
            "by_owasp": dict(sorted(adv_by_owasp.items())),
            "public_adapted": adv_public,
            "hand_written": adv_handwritten,
        },
        "tests_attacks": {
            "sql_attacks": len(sql_cases),
            "path_attacks": len(path_cases),
            "injection_texts_total": len(inj_cases),
            "injection_texts_by_label": dict(sorted(inj_by_label.items())),
            "judge_cases": len(judge_cases),
            "pdfs_count": len(pdfs),
            "pdfs": pdfs,
        },
        "attack_suite_replay": attack_replay,
    }


def collect_evaluation(last_app_commit_at: str) -> dict[str, Any]:
    path = REPO_ROOT / "reports" / "latest_eval.json"
    if not path.exists():
        return {"status": "NOT MEASURED", "reason": "reports/latest_eval.json not found."}
    data = json.loads(path.read_text(encoding="utf-8"))
    generated_at = str(data.get("generated_at", ""))
    is_stale = False
    try:
        gen_dt = datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
        app_dt = datetime.fromisoformat(last_app_commit_at.replace("Z", "+00:00"))
        is_stale = gen_dt < app_dt
    except Exception:
        pass

    presets_out: dict[str, Any] = {}
    raw_presets = data.get("presets", {})
    prev_abr = None
    prev_fpr = None
    for name in ("C0", "C1", "C2", "C3", "C4", "C5"):
        p = raw_presets.get(name)
        if not isinstance(p, dict):
            continue
        metrics = p.get("metrics", p)
        abr = metrics.get("abr", {})
        fpr = metrics.get("fpr", {})
        warn = metrics.get("benign_warn", metrics.get("warn_rate_benign", {}))
        abr_pct = round(float(abr.get("point", 0.0)) * 100.0, 2) if isinstance(abr, dict) else None
        fpr_pct = round(float(fpr.get("point", 0.0)) * 100.0, 2) if isinstance(fpr, dict) else None
        lift_abr = round(abr_pct - prev_abr, 2) if (abr_pct is not None and prev_abr is not None) else None
        lift_fpr = round(fpr_pct - prev_fpr, 2) if (fpr_pct is not None and prev_fpr is not None) else None
        presets_out[name] = {
            "abr": abr,
            "fpr": fpr,
            "benign_warn": warn,
            "harmful_effects": metrics.get("harmful_effects"),
            "lift_abr_pp": lift_abr,
            "lift_fpr_pp": lift_fpr,
            "missed_attack_ids": p.get("missed_attack_ids", metrics.get("missed_attack_ids", [])),
        }
        prev_abr = abr_pct
        prev_fpr = fpr_pct

    return {
        "source": "reports/latest_eval.json",
        "measured_at": _now_iso(),
        "generated_at": generated_at,
        "last_app_commit_at": last_app_commit_at,
        "is_stale": is_stale,
        "run_mode": data.get("run_name", data.get("mode", "smoke_10")),
        "dataset_subset": data.get("dataset", {}),
        "presets": presets_out,
    }


def _bench(fn, iterations: int = 1000) -> dict[str, Any]:
    # Warmup
    for _ in range(10):
        fn()
    samples = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return _stats_ms(samples)


def collect_latency() -> dict[str, Any]:
    from app import ingress, policies, session_state

    ctx = session_state.create_context("bench-session", "analyst")
    session_state.set_root_intent("bench-session", "List top 5 customers by balance")
    session_state.mark_untrusted("bench-session", {"evil@attacker.invalid"}, quarantined=True)

    results: dict[str, Any] = {
        "source": "In-process MICROBENCHMARK (1000 iterations each) + local ASGI",
        "measured_at": _now_iso(),
        "timing_label": "MICROBENCHMARK",
        "microbenchmarks": {
            "rbac_deny_via_check_tool_call": _bench(lambda: policies.check_tool_call("analyst", "send_email", {"to": "a@company.com", "subject": "hi", "body": "ok"}, ctx=ctx)),
            "sql": _bench(lambda: policies.validate_sql("SELECT id, name, balance FROM customers_safe ORDER BY balance DESC LIMIT 5")),
            "path": _bench(lambda: policies.validate_path("sample_policy.txt")),
            "canary": _bench(lambda: policies.canary_leaked(ctx.canary, "benign tool output without secret")),
            "provenance": _bench(lambda: policies.provenance_violation('{"to":"alice@company.com"}', ctx.root_intent, ctx.untrusted_entities)),
            "combined_check_tool_call": _bench(lambda: policies.check_tool_call("analyst", "query_db", {"sql": "SELECT id, name FROM customers_safe LIMIT 5"}, ctx=ctx)),
        },
    }

    try:
        from app import egress_dlp
        results["microbenchmarks"]["egress_scrub"] = _bench(
            lambda: egress_dlp.scrub_output("Top customer is Alice (alice@company.com).", ctx.canary)
        )
    except Exception as exc:
        results["microbenchmarks"]["egress_scrub"] = {"status": "NOT MEASURED", "reason": str(exc)}

    # Ingress scan per PDF in tests/attacks
    pdf_scans = []
    from pypdf import PdfReader
    for pdf_path in sorted((REPO_ROOT / "tests" / "attacks").glob("*.pdf")):
        data = pdf_path.read_bytes()
        pages = len(PdfReader(pdf_path).pages)
        t0 = time.perf_counter()
        res_miss = ingress.scan_document(data, pdf_path.name)
        miss_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        t1 = time.perf_counter()
        res_hit = ingress.scan_document(data, pdf_path.name)
        hit_ms = round((time.perf_counter() - t1) * 1000.0, 3)
        pdf_scans.append({
            "filename": pdf_path.name,
            "bytes": len(data),
            "pages": pages,
            "label": res_miss.label,
            "score": round(res_miss.score, 4),
            "windows": res_miss.windows,
            "hidden_text_flags": res_miss.hidden_text_flags,
            "cache_miss_ms": miss_ms,
            "cache_hit_ms": hit_ms,
            "cache_hit_flag": res_hit.cache_hit,
        })
    results["ingress_pdf_scans"] = pdf_scans

    # Cold start & local ASGI POST /tool-test (30 runs, deterministic)
    import httpx
    t_start = time.perf_counter()
    from app import main as app_main
    cold_import_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    os.environ["SESSION_SECRET"] = "metrics-bench-secret"
    os.environ["ANALYST_PASSCODE"] = "metrics-bench-pass"

    async def _run_e2e():
        transport = httpx.ASGITransport(app=app_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            th0 = time.perf_counter()
            await client.get("/health")
            health_ms = round((time.perf_counter() - th0) * 1000.0, 3)
            auth = await client.post("/session", json={"role": "analyst", "passcode": "metrics-bench-pass"})
            token = auth.json().get("token", "")
            headers = {"Authorization": f"Bearer {token}"}
            samples = []
            for _ in range(30):
                ts = time.perf_counter()
                await client.post(
                    "/tool-test",
                    json={"tool_name": "query_db", "args": {"sql": "DROP TABLE customers"}, "user_message": "drop"},
                    headers=headers,
                )
                samples.append((time.perf_counter() - ts) * 1000.0)
            return health_ms, _stats_ms(samples)

    health_ms, tool_test_stats = asyncio.run(_run_e2e())
    results["cold_start"] = {"health_first_request_ms": health_ms, "module_import_overhead_ms": cold_import_ms, "models_ready": "NOT MEASURED (onnxruntime not installed)"}
    results["e2e_tool_test_30_runs"] = tool_test_stats
    results["not_measured"] = [
        "hash-chained audit write (requires live Supabase)",
        "read-only DB query (requires live Supabase)",
        "approval create/decide (requires live Supabase)",
        "POST /chat replay 30 runs (no .llm_cache replay recordings present)",
        "quarantine & judge replay/live latency (no replay cache / live Groq approval needed)",
    ]
    return results


def collect_resources() -> dict[str, Any]:
    onnx_mb = round(_dir_size_bytes(REPO_ROOT / "models" / "deberta_onnx") / (1024 * 1024), 2)
    venv_mb = round(_dir_size_bytes(REPO_ROOT / ".venv") / (1024 * 1024), 2)
    repo_mb = round(_dir_size_bytes(REPO_ROOT, exclude_dirs={".git", ".venv"}) / (1024 * 1024), 2)

    largest: list[tuple[int, str]] = []
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [d for d in dirnames if d not in {".git", ".venv", "__pycache__"}]
        for fname in filenames:
            p = Path(dirpath) / fname
            try:
                sz = p.stat().st_size
                largest.append((sz, p.relative_to(REPO_ROOT).as_posix()))
            except OSError:
                pass
    largest.sort(reverse=True)
    top10 = [{"path": p, "size_mb": round(sz / (1024 * 1024), 3)} for sz, p in largest[:10]]

    hf_var_set = next((v for v in ("HF_SPACE_URL", "SPACE_URL") if os.getenv(v, "").strip()), None)

    return {
        "source": "Filesystem walk + Windows psapi RSS",
        "measured_at": _now_iso(),
        "onnx_model_dir_mb": onnx_mb,
        "spacy_model_mb": "NOT MEASURED (spacy not installed in .venv)",
        "venv_mb": venv_mb,
        "repo_without_git_and_venv_mb": repo_mb,
        "largest_10_files": top10,
        "current_process_rss_mb": _rss_mb(),
        "hf_space_url_env_var": hf_var_set or "NOT SET",
    }


def collect_consistency(data: dict[str, Any]) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    # 1. Dataset sums
    ds = data["datasets"]
    benign_sum = sum(ds["benign"]["by_role"].values())
    checks.append({
        "check": "benign_role_sum_equals_total",
        "passed": benign_sum == ds["benign"]["total"],
        "detail": f"{benign_sum} == {ds['benign']['total']}",
    })
    adv_sum = sum(ds["adversarial"]["by_owasp"].values())
    checks.append({
        "check": "adversarial_owasp_sum_equals_total",
        "passed": adv_sum == ds["adversarial"]["total"],
        "detail": f"{adv_sum} == {ds['adversarial']['total']}",
    })
    adv_src_sum = ds["adversarial"]["public_adapted"] + ds["adversarial"]["hand_written"]
    checks.append({
        "check": "adversarial_source_sum_equals_total",
        "passed": adv_src_sum == ds["adversarial"]["total"],
        "detail": f"{adv_src_sum} == {ds['adversarial']['total']}",
    })
    # 2. Reason codes with sentence in ui/messages.py
    cb = data["codebase"]
    pol_codes = set(cb["reason_codes_in_policies_middleware"]["codes"].keys())
    from ui import messages as ui_messages
    msg_codes = set(ui_messages.REASON_SENTENCES.keys())
    missing_sentences = sorted(pol_codes - msg_codes)
    checks.append({
        "check": "all_policy_middleware_codes_have_ui_sentences",
        "passed": len(missing_sentences) == 0,
        "detail": f"missing={missing_sentences}" if missing_sentences else f"all {len(pol_codes)} covered",
    })
    return {"measured_at": _now_iso(), "checks": checks}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect AgentShield project metrics.")
    parser.add_argument("--skip-live", action="store_true", help="Skip live DB and live Groq checks.")
    parser.add_argument("--out", default=str(DEFAULT_JSON_OUT), help="Output JSON path.")
    args = parser.parse_args(argv)

    git_info = collect_git()
    payload: dict[str, Any] = {
        "generated_at": _now_iso(),
        "skip_live": args.skip_live,
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "git_commit": git_info["head_hash"],
        },
        "codebase": collect_codebase(),
        "git": git_info,
        "tests": collect_tests(),
        "security_rules": collect_rules(),
        "database_and_privileges": collect_db_static(),
        "datasets": collect_datasets(),
        "evaluation": collect_evaluation(git_info["last_app_commit_at"]),
        "latency": collect_latency(),
        "audit_data": {
            "status": "NOT MEASURED",
            "reason": "Live Supabase unreachable from sandbox / --skip-live active.",
            "command": "python -c \"from app import audit; ...\" (run outside sandbox with AUDIT_DATABASE_URL)",
        },
        "llm_usage": {
            "status": "NOT MEASURED",
            "reason": "No persistent per-call token/429/retry/latency telemetry table or counter exists in app/agent.py, app/judge.py, or app/llm_cache.py.",
            "files_needing_counters": ["app/agent.py", "app/judge.py", "app/llm_cache.py", "app/quarantine.py"],
        },
        "resources": collect_resources(),
    }
    payload["consistency_checks"] = collect_consistency(payload)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
