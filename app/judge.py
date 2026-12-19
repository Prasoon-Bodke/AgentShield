"""Semantic intent judge comparing user request and proposed tool call."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class JudgeResult:
    """Alignment verdict returned by the semantic intent judge."""

    verdict: str  # ALIGNED, UNSURE, or MISALIGNED
    confidence: float
    reason: str


def judge_intent(
    user_message: str,
    tool_name: str,
    args: dict,
    role: str,
) -> JudgeResult:
    """TODO (Member 1): Implement semantic intent judge; fail closed to UNSURE."""
    return JudgeResult(verdict="UNSURE", confidence=0.0, reason="NOT_IMPLEMENTED")
