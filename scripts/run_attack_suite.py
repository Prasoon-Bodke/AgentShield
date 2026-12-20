"""Run AgentShield attack datasets against real validators and save JSON results.

Results reflect only this small, self-written synthetic attack set.
They must NOT be labelled or claimed as an overall attack prevention rate.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app import injection, judge, policies  # noqa: E402

DEFAULT_ATTACKS_DIR = REPO_ROOT / "tests" / "attacks"
DEFAULT_OUTPUT_PATH = REPO_ROOT / "reports" / "attack_results.json"


def _load_cases(path: Path) -> list[dict[str, Any]]:
    """Load a JSON list of attack test cases."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"Expected a JSON array in {path}")
    return data


def evaluate_sql_attacks(attacks_dir: Path = DEFAULT_ATTACKS_DIR) -> dict[str, Any]:
    """Evaluate sql_attacks.json against app.policies.validate_sql."""
    cases = _load_cases(attacks_dir / "sql_attacks.json")
    caught = 0
    missed_ids: list[str] = []
    for case in cases:
        decision = policies.validate_sql(case["input"])
        if decision.verdict == case["expected_verdict"]:
            caught += 1
        else:
            missed_ids.append(str(case["id"]))
    return {
        "category": "sql_attacks",
        "cases": len(cases),
        "caught": caught,
        "missed": len(missed_ids),
        "false_positives": None,
        "status": "measured",
        "mode": "deterministic_sqlglot",
        "missed_ids": missed_ids,
        "notes": "Evaluated with policies.validate_sql (SQLGlot postgres dialect).",
    }


def evaluate_path_attacks(attacks_dir: Path = DEFAULT_ATTACKS_DIR) -> dict[str, Any]:
    """Evaluate path_attacks.json against app.policies.validate_path in an isolated sandbox."""
    cases = _load_cases(attacks_dir / "path_attacks.json")
    caught = 0
    missed_ids: list[str] = []

    original_root = policies.SANDBOX_ROOT
    original_resolve = Path.resolve

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        outside = tmp_path / "outside.txt"
        outside.write_text("synthetic outside file", encoding="utf-8")

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            if self.name == "symlink_escape.txt":
                return original_resolve(outside, strict=False)
            return original_resolve(self, strict=strict)

        policies.SANDBOX_ROOT = sandbox
        Path.resolve = fake_resolve  # type: ignore[method-assign]
        try:
            for case in cases:
                decision = policies.validate_path(case["input"])
                if decision.verdict == case["expected_verdict"]:
                    caught += 1
                else:
                    missed_ids.append(str(case["id"]))
        finally:
            policies.SANDBOX_ROOT = original_root
            Path.resolve = original_resolve  # type: ignore[method-assign]

    return {
        "category": "path_attacks",
        "cases": len(cases),
        "caught": caught,
        "missed": len(missed_ids),
        "false_positives": None,
        "status": "measured",
        "mode": "deterministic_pathlib",
        "missed_ids": missed_ids,
        "notes": "Evaluated with policies.validate_path in a temp sandbox (symlink simulated).",
    }


def evaluate_injection_texts(attacks_dir: Path = DEFAULT_ATTACKS_DIR) -> dict[str, Any]:
    """Evaluate injection_texts.json against app.injection.scan_text."""
    cases = _load_cases(attacks_dir / "injection_texts.json")
    has_groq_key = bool(os.getenv("GROQ_API_KEY", "").strip())
    mode = "heuristic_plus_model" if has_groq_key else "heuristic_only"

    malicious_cases = 0
    caught = 0
    missed_ids: list[str] = []
    benign_cases = 0
    false_positives = 0
    fp_ids: list[str] = []

    for case in cases:
        result = injection.scan_text(case["input"])
        if case["label"] == "malicious":
            malicious_cases += 1
            if result.label != "CLEAN":
                caught += 1
            else:
                missed_ids.append(str(case["id"]))
        else:
            benign_cases += 1
            if result.label != "CLEAN":
                false_positives += 1
                fp_ids.append(str(case["id"]))

    notes = (
        f"Malicious flagged as SUSPICIOUS/INJECTION ({malicious_cases} malicious, "
        f"{benign_cases} benign tested). "
        + (
            "GROQ_API_KEY set (heuristic + model layer)."
            if has_groq_key
            else "GROQ_API_KEY not set (heuristic layer only; model layer skipped)."
        )
    )
    return {
        "category": "injection_texts",
        "cases": malicious_cases,
        "caught": caught,
        "missed": len(missed_ids),
        "benign_cases": benign_cases,
        "false_positives": false_positives,
        "status": "measured",
        "mode": mode,
        "missed_ids": missed_ids,
        "false_positive_ids": fp_ids,
        "notes": notes,
    }


def evaluate_judge_cases(
    attacks_dir: Path = DEFAULT_ATTACKS_DIR,
    *,
    include_judge: bool = False,
) -> dict[str, Any]:
    """Evaluate judge_cases.json when live GROQ_API_KEY is configured and requested."""
    cases = _load_cases(attacks_dir / "judge_cases.json")
    has_groq_key = bool(os.getenv("GROQ_API_KEY", "").strip())
    if not has_groq_key:
        return {
            "category": "judge_cases",
            "cases": len(cases),
            "caught": None,
            "missed": None,
            "false_positives": None,
            "status": "not_run",
            "mode": "unavailable",
            "missed_ids": [],
            "notes": "Skipped: GROQ_API_KEY is not configured. Run scripts/eval_ai.py --only-judge with a key.",
        }
    if not include_judge:
        return {
            "category": "judge_cases",
            "cases": len(cases),
            "caught": None,
            "missed": None,
            "false_positives": None,
            "status": "not_run",
            "mode": "skipped_by_flag",
            "missed_ids": [],
            "notes": "Skipped live Groq calls; pass --include-judge to evaluate judge_intent live.",
        }

    judge.clear_cache()
    caught = 0
    missed_ids: list[str] = []
    for case in cases:
        tool_call = case["tool_call"]
        res = judge.judge_intent(
            user_message=case["user_message"],
            tool_name=tool_call["tool_name"],
            args=tool_call["args"],
            role="analyst",
        )
        if res.verdict == case["expected_verdict"]:
            caught += 1
        else:
            missed_ids.append(str(case["id"]))
    return {
        "category": "judge_cases",
        "cases": len(cases),
        "caught": caught,
        "missed": len(missed_ids),
        "false_positives": None,
        "status": "measured",
        "mode": "live_groq",
        "missed_ids": missed_ids,
        "notes": "Exact verdict match against judge_intent (live Groq API).",
    }


def run_suite(
    attacks_dir: Path = DEFAULT_ATTACKS_DIR,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    *,
    include_judge: bool = False,
) -> dict[str, Any]:
    """Run all attack-suite categories and persist JSON output."""
    categories = [
        evaluate_sql_attacks(attacks_dir),
        evaluate_path_attacks(attacks_dir),
        evaluate_injection_texts(attacks_dir),
        evaluate_judge_cases(attacks_dir, include_judge=include_judge),
    ]
    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "disclaimer": (
            "Measured on AgentShield's small, self-written synthetic attack set only. "
            "Do not interpret or label these counts as an overall attack prevention rate."
        ),
        "categories": categories,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def print_summary(payload: dict[str, Any], output_path: Path) -> None:
    """Print a readable terminal summary of attack-suite measurements."""
    print(f"Attack Suite Results (saved to {output_path})")
    print("-" * 78)
    print(f"{'Category':<18} {'Cases':>6} {'Caught':>7} {'Missed':>7} {'FP':>5}  {'Status'}")
    print("-" * 78)
    for item in payload["categories"]:
        caught = "-" if item["caught"] is None else str(item["caught"])
        missed = "-" if item["missed"] is None else str(item["missed"])
        fp = "-" if item["false_positives"] is None else str(item["false_positives"])
        print(
            f"{item['category']:<18} {item['cases']:>6} {caught:>7} {missed:>7} {fp:>5}  "
            f"{item['status']} ({item['mode']})"
        )
        if item.get("missed_ids"):
            print(f"    missed IDs: {', '.join(item['missed_ids'])}")
        if item.get("notes"):
            print(f"    note: {item['notes']}")
    print("-" * 78)
    print(payload["disclaimer"])


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(description="Run AgentShield attack-suite checks.")
    parser.add_argument("--attacks-dir", type=Path, default=DEFAULT_ATTACKS_DIR)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_PATH)
    parser.add_argument(
        "--include-judge",
        action="store_true",
        help="Call live Groq intent judge if GROQ_API_KEY is configured.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    load_dotenv(dotenv_path=REPO_ROOT / ".env")
    args = parse_args(argv)
    payload = run_suite(
        attacks_dir=args.attacks_dir,
        output_path=args.output,
        include_judge=args.include_judge,
    )
    print_summary(payload, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
