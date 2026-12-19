"""Prompt-injection scanner for uploaded document text."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ScanResult:
    """Classification result produced by the injection scanner."""

    label: str  # CLEAN, SUSPICIOUS, or INJECTION
    score: float  # 0.0 to 1.0
    reason: str


def scan_text(text: str) -> ScanResult:
    """TODO (Member 1): Implement prompt-injection scanning; fail closed to SUSPICIOUS."""
    return ScanResult(label="SUSPICIOUS", score=0.5, reason="NOT_IMPLEMENTED")
