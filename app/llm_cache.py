"""Disk-backed LLM response cache, per-session call budget, and backoff helpers."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import time
from pathlib import Path
from typing import Any, Callable

from groq import RateLimitError

from app import session_state

logger = logging.getLogger(__name__)

DEFAULT_CACHE_DIR = Path(".llm_cache")
DEFAULT_LLM_CALL_BUDGET = 40
MAX_RETRIES = 3
DEFAULT_BASE_DELAY_SECONDS = 0.5
VALID_CACHE_MODES = frozenset({"off", "record", "replay"})


class CacheMissError(RuntimeError):
    """Raised in LLM_CACHE=replay mode when a requested key is not cached."""


class BudgetExceededError(RuntimeError):
    """Raised when a session exhausts its configured LLM_CALL_BUDGET."""


def get_cache_mode() -> str:
    """Resolve LLM_CACHE mode ('off', 'record', or 'replay'; defaults to 'off')."""
    raw = os.getenv("LLM_CACHE", "off").strip().lower()
    if raw in VALID_CACHE_MODES:
        return raw
    return "off"


def get_call_budget() -> int:
    """Resolve LLM_CALL_BUDGET from env (default 40)."""
    raw = os.getenv("LLM_CALL_BUDGET", "").strip()
    if not raw:
        return DEFAULT_LLM_CALL_BUDGET
    try:
        value = int(raw)
        return max(0, value)
    except ValueError:
        return DEFAULT_LLM_CALL_BUDGET


def get_fallback_model() -> str:
    """Resolve optional LLM_FALLBACK_MODEL from env."""
    return os.getenv("LLM_FALLBACK_MODEL", "").strip()


def make_cache_key(key_parts: Any) -> str:
    """Return a deterministic SHA-256 hex digest for JSON-serializable key parts."""
    canonical = json.dumps(key_parts, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def cached_chat(
    key_parts: Any,
    call_fn: Callable[[], Any],
    *,
    mode: str | None = None,
    cache_dir: Path | None = None,
) -> Any:
    """Execute call_fn through the disk cache honouring LLM_CACHE (off, record, replay)."""
    active_mode = (mode or get_cache_mode()).strip().lower()
    if active_mode == "off":
        return call_fn()

    target_dir = cache_dir if cache_dir is not None else DEFAULT_CACHE_DIR
    key = make_cache_key(key_parts)
    entry_path = target_dir / f"{key}.json"

    if active_mode == "replay":
        if not entry_path.is_file():
            raise CacheMissError(f"LLM cache miss in replay mode for key {key[:12]}.")
        return json.loads(entry_path.read_text(encoding="utf-8"))

    if active_mode == "record":
        result = call_fn()
        target_dir.mkdir(parents=True, exist_ok=True)
        entry_path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
        return result

    return call_fn()


def consume_budget(session_id: str | None) -> bool:
    """Atomically increment SessionContext.llm_calls if under LLM_CALL_BUDGET.

    Returns True when allowed (or when no session context exists), False when exhausted.
    """
    if not session_id:
        return True
    try:
        ctx = session_state.get_context(session_id)
    except Exception:
        return True
    if ctx is None:
        return True
    budget = get_call_budget()
    if ctx.llm_calls >= budget:
        logger.warning("LLM call budget exhausted for session_id=%s (budget=%d).", session_id, budget)
        return False
    ctx.llm_calls += 1
    return True


def is_rate_limit_error(exc: Exception) -> bool:
    """Return True if exc represents an HTTP 429 rate-limit error."""
    if isinstance(exc, RateLimitError):
        return True
    return getattr(exc, "status_code", None) == 429


def is_retryable_error(exc: Exception) -> bool:
    """Return True for HTTP 429 and 5xx server errors."""
    if is_rate_limit_error(exc):
        return True
    status = getattr(exc, "status_code", None)
    return isinstance(status, int) and 500 <= status < 600


def retry_after_seconds(exc: Exception) -> float | None:
    """Parse numeric Retry-After header from an HTTP exception, if present."""
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
    if not headers:
        return None
    for k, v in headers.items():
        if str(k).lower() == "retry-after":
            try:
                val = float(str(v).strip())
                return val if val >= 0.0 else None
            except ValueError:
                return None
    return None


def call_with_backoff(
    call_fn: Callable[[str], Any],
    primary_model: str,
    *,
    max_tries: int = MAX_RETRIES,
    base_delay: float = DEFAULT_BASE_DELAY_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
    jitter_fn: Callable[[float, float], float] = random.uniform,
) -> Any:
    """Call call_fn(model) with exponential backoff + jitter on 429/5xx, honouring Retry-After.

    If primary_model keeps returning 429 and LLM_FALLBACK_MODEL is set, falls back once.
    """
    tries = max(1, max_tries)
    last_exc: Exception | None = None
    all_rate_limited = True

    for attempt in range(tries):
        try:
            return call_fn(primary_model)
        except Exception as exc:
            last_exc = exc
            if not is_retryable_error(exc):
                raise
            if not is_rate_limit_error(exc):
                all_rate_limited = False
            if attempt + 1 >= tries:
                break
            ra = retry_after_seconds(exc)
            if ra is not None:
                delay = ra
            else:
                delay = base_delay * (2**attempt) + jitter_fn(0.0, base_delay * 0.5)
            logger.info(
                "Retrying model=%s after %.2fs (attempt %d/%d).",
                primary_model,
                delay,
                attempt + 1,
                tries,
            )
            sleep_fn(delay)

    fallback = get_fallback_model()
    if all_rate_limited and fallback and fallback != primary_model:
        logger.warning(
            "Primary model %s exhausted with 429; trying LLM_FALLBACK_MODEL=%s.",
            primary_model,
            fallback,
        )
        return call_fn(fallback)

    assert last_exc is not None
    raise last_exc
