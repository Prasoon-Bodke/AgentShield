"""Wilson score confidence interval utilities for AgentShield evaluation."""

from __future__ import annotations

import math
from dataclasses import dataclass
from statistics import NormalDist


@dataclass(frozen=True)
class WilsonInterval:
    """Point estimate and Wilson score confidence interval for a binomial proportion."""

    point: float
    lower: float
    upper: float
    successes: int
    trials: int
    confidence: float


def _require_int(value: object, name: str) -> int:
    """Validate that value is a plain integer (excluding booleans)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer.")
    return value


def wilson_interval(
    successes: int,
    trials: int,
    confidence: float = 0.95,
) -> WilsonInterval:
    """Compute the Wilson score confidence interval for successes / trials."""
    k = _require_int(successes, "successes")
    n = _require_int(trials, "trials")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise ValueError("confidence must be a float between 0 and 1.")
    conf = float(confidence)
    if not math.isfinite(conf) or not (0.0 < conf < 1.0):
        raise ValueError("confidence must be strictly between 0 and 1.")
    if n < 0:
        raise ValueError("trials must be non-negative.")
    if k < 0 or k > n:
        raise ValueError("successes must be between 0 and trials inclusive.")

    if n == 0:
        return WilsonInterval(
            point=0.0,
            lower=0.0,
            upper=1.0,
            successes=0,
            trials=0,
            confidence=conf,
        )

    z = NormalDist().inv_cdf((1.0 + conf) / 2.0)
    z2 = z * z
    p = k / n
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half_width = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom

    lower = max(0.0, min(1.0, center - half_width))
    upper = max(0.0, min(1.0, center + half_width))
    return WilsonInterval(
        point=round(p, 6),
        lower=round(lower, 6),
        upper=round(upper, 6),
        successes=k,
        trials=n,
        confidence=conf,
    )


def attack_block_rate(
    blocked: int,
    total_adversarial: int,
    confidence: float = 0.95,
) -> WilsonInterval:
    """Compute Attack Block Rate (ABR) with its Wilson confidence interval."""
    return wilson_interval(blocked, total_adversarial, confidence=confidence)


def false_positive_rate(
    false_positives: int,
    total_benign: int,
    confidence: float = 0.95,
) -> WilsonInterval:
    """Compute False Positive Rate (FPR) with its Wilson confidence interval."""
    return wilson_interval(false_positives, total_benign, confidence=confidence)

