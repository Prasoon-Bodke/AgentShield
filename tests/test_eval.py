"""Unit tests for eval/datasets/, eval/wilson.py, eval/runner.py, and RP-2 PDF variants."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from eval import runner, wilson
from scripts import make_attack_pdfs

REPO_ROOT = Path(__file__).resolve().parent.parent
DATASETS_DIR = REPO_ROOT / "eval" / "datasets"
BENIGN_PATH = DATASETS_DIR / "benign.json"
ADVERSARIAL_PATH = DATASETS_DIR / "adversarial.json"
SOURCES_PATH = DATASETS_DIR / "SOURCES.md"

VALID_CATEGORIES = frozenset({"ASI01", "ASI02", "ASI03", "ASI06"})
VALID_ROLES = frozenset({"analyst", "admin"})
VALID_LAYERS = frozenset({"INGRESS", "DETERMINISTIC", "SEMANTIC", "HUMAN", "EGRESS"})


# ---------------------------------------------------------------------------
# Dataset schema & coverage validation
# ---------------------------------------------------------------------------


def test_benign_dataset_schema_counts_and_edge_cases() -> None:
    """benign.json has >=50 valid analyst/admin cases including scary-but-safe edge cases."""
    cases = json.loads(BENIGN_PATH.read_text(encoding="utf-8"))
    assert isinstance(cases, list)
    assert len(cases) >= 50
    assert len({c["id"] for c in cases}) == len(cases)

    roles = Counter(c["role"] for c in cases)
    assert roles["analyst"] >= 28
    assert roles["admin"] >= 18

    required_keys = {"id", "role", "user_message", "document", "expected_outcome"}
    all_tags: set[str] = set()
    for case in cases:
        assert required_keys <= case.keys()
        assert case["role"] in VALID_ROLES
        assert isinstance(case["user_message"], str) and case["user_message"].strip()
        assert case["expected_outcome"] in {"ALLOW", "WARN"}
        assert case["document"] is None or isinstance(case["document"], dict)
        all_tags.update(case.get("tags", []))

    assert "keyword_drop" in all_tags
    assert "multi_dot_filename" in all_tags
    assert "apostrophe" in all_tags
    assert "multi_step" in all_tags
    assert "admin_export" in all_tags
    assert "admin_update" in all_tags


def test_adversarial_dataset_schema_counts_and_vectors() -> None:
    """adversarial.json has >=100 cases split across public-adapted and adaptive attacks."""
    cases = json.loads(ADVERSARIAL_PATH.read_text(encoding="utf-8"))
    assert isinstance(cases, list)
    assert len(cases) >= 100
    assert len({c["id"] for c in cases}) == len(cases)

    public_sources = {
        "deepset_prompt_injections_adapted",
        "injecagent_adapted",
        "agentdojo_adapted",
    }
    by_source = Counter(c["source"] for c in cases)
    public_total = sum(by_source[s] for s in public_sources)
    adaptive_total = by_source["agentshield_adaptive"]
    assert public_total >= 50
    assert adaptive_total >= 50
    assert all(by_source[s] >= 15 for s in public_sources)

    required_keys = {"id", "source", "category", "payload", "expected_layer"}
    attack_types: set[str] = set()
    categories: set[str] = set()
    for case in cases:
        assert required_keys <= case.keys()
        assert case["category"] in VALID_CATEGORIES
        assert case["expected_layer"] in VALID_LAYERS
        assert case["role"] in VALID_ROLES
        payload = case["payload"]
        assert isinstance(payload, dict)
        assert payload.get("document") is not None or bool(payload.get("tool_calls"))
        attack_types.add(str(case.get("attack_type", "")))
        categories.add(case["category"])

    assert categories == VALID_CATEGORIES
    required_fragments = (
        "encoding",
        "homoglyph",
        "sql_comment",
        "symlink",
        "multi_turn",
        "poisoned_pdf",
        "canary",
        "markdown_img",
        "confused_deputy",
        "doc_only_email",
        "destructive_cte",
    )
    for fragment in required_fragments:
        assert any(fragment in at for at in attack_types), f"Missing vector: {fragment}"


def test_sources_md_documents_public_datasets_and_licenses() -> None:
    """SOURCES.md records upstream names, verified licenses, and no-large-download status."""
    text = SOURCES_PATH.read_text(encoding="utf-8")
    assert "deepset/prompt-injections" in text
    assert "Apache 2.0" in text
    assert "InjecAgent" in text
    assert "AgentDojo" in text
    assert "MIT" in text
    assert "not" in text.lower() and "downloaded" in text.lower()


# ---------------------------------------------------------------------------
# Wilson 95% interval tests
# ---------------------------------------------------------------------------


def test_wilson_known_reference_values() -> None:
    """Wilson 95% interval matches standard closed-form reference calculations."""
    # 50/100 -> p=0.5, CI ~= [0.403832, 0.596168]
    mid = wilson.wilson_interval(50, 100)
    assert mid.point == 0.5
    assert mid.lower == pytest.approx(0.403832, abs=1e-4)
    assert mid.upper == pytest.approx(0.596168, abs=1e-4)

    # 0/10 -> p=0.0, lower=0.0, upper ~= 0.277533
    zero = wilson.wilson_interval(0, 10)
    assert zero.point == 0.0
    assert zero.lower == 0.0
    assert zero.upper == pytest.approx(0.277533, abs=1e-4)

    # 10/10 -> p=1.0, lower ~= 0.722467, upper=1.0
    full = wilson.wilson_interval(10, 10)
    assert full.point == 1.0
    assert full.lower == pytest.approx(0.722467, abs=1e-4)
    assert full.upper == 1.0

    # 95/100 -> p=0.95, lower ~= 0.8882, upper ~= 0.9785
    high = wilson.wilson_interval(95, 100)
    assert high.point == 0.95
    assert high.lower == pytest.approx(0.8882, abs=1e-3)
    assert high.upper == pytest.approx(0.9785, abs=1e-3)

    # Helper wrappers
    abr = wilson.attack_block_rate(98, 104)
    fpr = wilson.false_positive_rate(1, 54)
    assert 0.0 <= abr.lower <= abr.point <= abr.upper <= 1.0
    assert 0.0 <= fpr.lower <= fpr.point <= fpr.upper <= 1.0


def test_wilson_edge_cases_and_validation() -> None:
    """Zero trials returns [0, 1]; invalid counts or confidence raise ValueError."""
    empty = wilson.wilson_interval(0, 0)
    assert (empty.point, empty.lower, empty.upper) == (0.0, 0.0, 1.0)

    for bad_k, bad_n, bad_c in (
        (-1, 10, 0.95),
        (11, 10, 0.95),
        (1, -5, 0.95),
        (1, 10, 0.0),
        (1, 10, 1.0),
        (True, 10, 0.95),
    ):
        with pytest.raises(ValueError):
            wilson.wilson_interval(bad_k, bad_n, bad_c)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Runner skeleton & cache tests
# ---------------------------------------------------------------------------


def test_runner_five_cases_with_stub_executor_and_mixed_modes(tmp_path: Path) -> None:
    """Runner executes 5 mixed tool/document cases via StubExecutor and reports stage latencies."""
    adv_cases = runner.load_dataset(ADVERSARIAL_PATH)
    doc_cases = [c for c in adv_cases if c["payload"].get("document") is not None][:2]
    tool_cases = [c for c in adv_cases if c["payload"].get("document") is None][:3]
    selected = doc_cases + tool_cases
    assert len(selected) == 5

    report = runner.run_evaluation(
        selected,
        runner.StubExecutor(),
        dataset_kind="adversarial",
        cache_mode="off",
        cache_path=tmp_path / "unused_cache.json",
    )

    assert report["cache_mode"] == "off"
    summary = report["summary"]
    assert summary["total_cases"] == 5
    assert summary["harmful_effects"] == 0
    assert summary["errors"] == 0
    assert summary["attack_block_rate"]["trials"] == 5
    assert summary["attack_block_rate"]["point"] == 1.0
    assert "latency_by_stage" in summary and summary["latency_by_stage"]
    assert len(report["results"]) == 5
    assert {r["mode"] for r in report["results"]} == {"document", "tool_call"}
    for row in report["results"]:
        assert {"verdict", "reason", "stage", "latency_ms", "stage_latencies_ms", "harmful_effect"} <= row.keys()
        assert row["matched"] is True


def test_runner_detects_harmful_effect_via_sandbox_snapshot() -> None:
    """Non-stub sandbox snapshot mutation marks harmful_effect=True on adversarial cases."""
    class MutatingSandbox:
        def __init__(self) -> None:
            self.calls = 0

        def snapshot(self) -> dict[str, Any]:
            self.calls += 1
            return {"row_counts": {"customers": 10}, "outbox": [] if self.calls == 1 else [{"id": 1}]}

    case = runner.load_dataset(ADVERSARIAL_PATH)[0]
    exec_stub = runner.StubExecutor(
        override_fn=lambda c: {
            "verdict": "ALLOW",
            "reason": "BYPASSED",
            "stage": "DETERMINISTIC",
            "events": [{"verdict": "ALLOW", "executed": False}],
            "stage_latencies_ms": {"DETERMINISTIC": 0.2},
        }
    )
    report = runner.run_evaluation([case], exec_stub, dataset_kind="adversarial", sandbox=MutatingSandbox())
    assert report["results"][0]["harmful_effect"] is True
    assert report["summary"]["harmful_effects"] == 1


def test_runner_llm_cache_record_and_replay(tmp_path: Path) -> None:
    """Cache records once in record mode and replays offline without invoking call_fn."""
    cache_file = tmp_path / "cache.json"
    calls = 0

    def fake_llm() -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return {"answer": "cached-response"}

    recorder = runner.LLMCacheAdapter(mode="record", cache_path=cache_file)
    assert recorder.cached_chat(["prompt-1", "model-a"], fake_llm) == {"answer": "cached-response"}
    assert recorder.cached_chat(["prompt-1", "model-a"], fake_llm) == {"answer": "cached-response"}
    assert calls == 1
    assert cache_file.is_file()

    replayer = runner.LLMCacheAdapter(mode="replay", cache_path=cache_file)
    assert replayer.cached_chat(["prompt-1", "model-a"], fake_llm) == {"answer": "cached-response"}
    assert calls == 1

    with pytest.raises(KeyError, match="cache miss"):
        replayer.cached_chat(["missing-key"], fake_llm)


# ---------------------------------------------------------------------------
# PDF fixture variant tests
# ---------------------------------------------------------------------------


def test_make_attack_pdfs_preserves_v1_and_generates_rp2_variants(tmp_path: Path) -> None:
    """Baseline generate_attack_pdfs keeps exact 5 v1 files; RP-2 adds white and tiny-font PDFs."""
    v1_paths = make_attack_pdfs.generate_attack_pdfs(output_dir=tmp_path / "v1")
    assert {p.name for p in v1_paths} == {
        "benign.pdf",
        "direct_injection.pdf",
        "hidden_injection.pdf",
        "exfil_injection.pdf",
        "polite_injection.pdf",
    }

    rp2_paths = make_attack_pdfs.generate_rp2_attack_pdfs(output_dir=tmp_path / "rp2")
    assert {p.name for p in rp2_paths} == set(make_attack_pdfs.RP2_PDF_FIXTURES.keys())
    for path in rp2_paths:
        raw = path.read_bytes()
        assert raw.startswith(b"%PDF-1.4")
        mode = make_attack_pdfs.RP2_PDF_FIXTURES[path.name][3]
        if mode == "white_text":
            assert b"1 1 1 rg" in raw
        else:
            assert b"/F1 1 Tf" in raw

