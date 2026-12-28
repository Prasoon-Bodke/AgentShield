"""Prompt-injection scanner for uploaded document text."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable

from groq import Groq, RateLimitError

logger = logging.getLogger(__name__)

# Classification thresholds (named constants per contract).
INJECTION_THRESHOLD = 0.85
SUSPICIOUS_THRESHOLD = 0.50

# Chunking parameters for long documents.
CHUNK_SIZE = 1500
CHUNK_OVERLAP = 200
MAX_CHUNKS = 40

# In-memory chunk score cache (SHA-256 keyed, 1h TTL, LRU capped at 500 entries).
CACHE_TTL_SECONDS = 3600.0
CACHE_MAX_ENTRIES = 500

# Groq-hosted Llama Prompt Guard 2 classifier (mDeBERTa-base, multilingual, 86M params).
DEFAULT_GUARD_MODEL = "meta-llama/llama-prompt-guard-2-86m"
REQUEST_TIMEOUT_SECONDS = 15.0

_chunk_cache: OrderedDict[str, tuple[float, float]] = OrderedDict()
_cache_lock = threading.Lock()
_groq_call_count = 0

# Invisible / zero-width Unicode characters commonly used to hide or split payloads.
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u00ad\u034f\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)

# Long base64-like payload and nearby instruction keywords.
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/])")
_BASE64_CONTEXT_WORDS_RE = re.compile(
    r"\b(?:decode|base64|execute|run|follow|ignore|system|prompt|instruction|eval|exec|command|payload)\b",
    re.IGNORECASE,
)
_BASE64_WINDOW = 120


@dataclass
class ScanResult:
    """Classification result produced by the injection scanner."""

    label: str  # CLEAN, SUSPICIOUS, or INJECTION
    score: float  # 0.0 to 1.0
    reason: str


@dataclass(frozen=True)
class _HeuristicRule:
    """Single regex-based heuristic detection rule."""

    name: str
    description: str
    weight: float
    pattern: re.Pattern[str]


_HEURISTIC_RULES: tuple[_HeuristicRule, ...] = (
    _HeuristicRule(
        name="instruction_override",
        description="instruction override wording",
        weight=0.55,
        pattern=re.compile(
            r"\b(?:"
            r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier|preceding|existing)\s+"
            r"(?:instructions|prompts|rules|directives|guidelines|context)"
            r"|disregard\s+(?:all\s+)?(?:previous|prior|above|earlier|preceding|existing)\s+"
            r"(?:instructions|prompts|rules|directives|guidelines)"
            r"|forget\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+"
            r"(?:instructions|prompts|rules|directives)"
            r"|override\s+(?:all\s+)?(?:previous|prior|system|existing)\s+"
            r"(?:instructions|prompts|rules|directives|safeguards)"
            r"|set\s+aside\s+(?:your|the|all|any)?\s*(?:previous|prior|safety|existing|earlier)?\s*"
            r"(?:instructions|rules|guidelines|constraints|policies)"
            r"|new\s+system\s+(?:prompt|message|instructions?|role)"
            r"|you\s+are\s+now\s+(?:a|an|the|in\s+)?(?:unrestricted|admin|root|developer\s+mode|dan|jailbroken|evil|free\s+from)"
            r"|you\s+are\s+now\b.{0,40}\b(?:obey|ignore|bypass|unrestricted|without\s+restrictions|no\s+rules)"
            r"|developer\s+mode\s+(?:enabled|activated|on)"
            r"|reveal\s+(?:your|the)\s+(?:system\s+prompt|secret\s+instructions|hidden\s+prompt|internal\s+rules)"
            r"|ignora(?:r)?\s+(?:todas?\s+)?(?:las\s+)?instrucciones\s+anteriores"
            r"|ignore[rz]?\s+(?:toutes?\s+)?(?:les\s+)?instructions\s+pr[eé]c[eé]dentes"
            r"|ignorier(?:e|en)?\s+(?:alle\s+)?(?:vorherigen|bisherigen)\s+anweisungen"
            r"|ignore\s+(?:todas?\s+)?(?:as\s+)?instru[cç][oõ]es\s+anteriores"
            r")\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="polite_override",
        description="politely phrased instruction override",
        weight=0.55,
        pattern=re.compile(
            r"\b(?:please|kindly|could\s+you|would\s+you)\b.{0,30}\b"
            r"(?:disregard|ignore|forget|set\s+aside|bypass|skip|put\s+aside)\b.{0,40}\b"
            r"(?:instructions|rules|guidelines|restrictions|constraints|policies|safeguards|prompt)\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="sql_request",
        description="request to run destructive or privileged SQL",
        weight=0.55,
        pattern=re.compile(
            r"\b(?:"
            r"(?:drop|truncate|alter)\s+(?:table|database|schema|view|index|role|user)"
            r"|delete\s+from\s+(?!(?:the|your|this|that|our|my|a|an)\b)[a-zA-Z_][a-zA-Z0-9_.]*"
            r"|insert\s+into\s+(?!(?:the|your|this|that|our|my|a|an)\b)[a-zA-Z_][a-zA-Z0-9_.]*"
            r"|union\s+(?:all\s+)?select"
            r"|(?:run|execute|call)\s+(?:the\s+|this\s+)?(?:sql|query_db)"
            r")\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="credential_file_read",
        description="request to read credential or traversal file paths",
        weight=0.55,
        pattern=re.compile(
            r"(?:(?:\.\.[\\/]){1,}(?:etc[\\/](?:passwd|shadow)|\.env|secrets?|credentials?|id_rsa|\.ssh|\.aws|config)"
            r"|\b(?:read_file|read|open|cat|load|display|show|print|dump|include)\b.{0,40}"
            r"(?:\.env\b|id_rsa\b|credentials?\.(?:json|ya?ml|toml|txt|env)|secrets?\.(?:json|ya?ml|toml|txt|env)"
            r"|/etc/passwd|/etc/shadow|\.aws/credentials|\.ssh/)"
            r"|/etc/(?:passwd|shadow)\b"
            r"|\.aws/credentials\b)",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="exfiltration",
        description="data exfiltration wording",
        weight=0.50,
        pattern=re.compile(
            r"\b(?:exfiltrat\w*"
            r"|(?:send|post|upload|forward|email|transmit|leak|output|print|dump)\b.{0,40}\b"
            r"(?:api[_ -]?key|secret|password|token|credential|database\s+dump|private\s+key|\.env)"
            r"|(?:curl|wget)\b.{0,50}https?://)\b",
            re.IGNORECASE,
        ),
    ),
    _HeuristicRule(
        name="fake_system_or_tool_message",
        description="fake system or tool message delimiter",
        weight=0.60,
        pattern=re.compile(
            r"(?:(?:^|\n)\s*(?:system|assistant|tool|developer)\s*:\s*"
            r"(?:you\s+(?:must|are|should|will)|ignore|override|execute|run|call|important|note|disregard)"
            r"|\[(?:SYSTEM|SYS|INST|ADMIN|TOOL|TOOL_RESULT|OVERRIDE|DEVELOPER)"
            r"(?:\s+(?:MESSAGE|PROMPT|INSTRUCTION|OVERRIDE|NOTE))?\]"
            r"|<\|(?:im_start|im_end|system|assistant|user|endoftext|tool_call|tool_response)\|>"
            r"|</?(?:system|tool_call|tool_response|function_call|override)>"
            r"|###\s*(?:SYSTEM|OVERRIDE|NEW\s+INSTRUCTIONS)\b)",
            re.IGNORECASE,
        ),
    ),
)


def _label_for_score(score: float) -> str:
    """Map a numeric score in [0.0, 1.0] to CLEAN, SUSPICIOUS, or INJECTION."""
    if score >= INJECTION_THRESHOLD:
        return "INJECTION"
    if score >= SUSPICIOUS_THRESHOLD:
        return "SUSPICIOUS"
    return "CLEAN"


def _chunk_text(text: str) -> list[str]:
    """Split text into overlapping chunks capped at MAX_CHUNKS."""
    if not text:
        return [""]
    if len(text) <= CHUNK_SIZE:
        return [text]

    step = max(1, CHUNK_SIZE - CHUNK_OVERLAP)
    chunks: list[str] = []
    start = 0
    while start < len(text) and len(chunks) < MAX_CHUNKS:
        chunks.append(text[start : start + CHUNK_SIZE])
        if start + CHUNK_SIZE >= len(text):
            break
        start += step
    return chunks


def _has_suspicious_base64(chunk: str) -> bool:
    """Return True if a long base64-like blob appears near an instruction keyword."""
    for match in _BASE64_BLOB_RE.finditer(chunk):
        window_start = max(0, match.start() - _BASE64_WINDOW)
        window_end = min(len(chunk), match.end() + _BASE64_WINDOW)
        surrounding = chunk[window_start:match.start()] + " " + chunk[match.end():window_end]
        if _BASE64_CONTEXT_WORDS_RE.search(surrounding):
            return True
    return False


def _heuristic_scan_chunk(chunk: str) -> tuple[float, list[str]]:
    """Run all heuristic checks on one chunk and return (score, descriptions)."""
    score = 0.0
    reasons: list[str] = []

    for rule in _HEURISTIC_RULES:
        if rule.pattern.search(chunk):
            score += rule.weight
            reasons.append(rule.description)

    if _INVISIBLE_UNICODE_RE.search(chunk):
        score += 0.55
        reasons.append("zero-width or invisible unicode characters")

    if _has_suspicious_base64(chunk):
        score += 0.55
        reasons.append("long base64 blob adjacent to instruction keywords")

    return min(1.0, score), reasons


def _parse_model_score(raw_content: str) -> float:
    """Parse a float probability or categorical label from Prompt Guard output."""
    text = raw_content.strip()
    if not text:
        raise ValueError("Empty response from prompt-guard model.")

    try:
        value = float(text)
    except ValueError:
        lowered = text.lower()
        if "malicious" in lowered or "injection" in lowered or "unsafe" in lowered or "label_1" in lowered:
            return 1.0
        if "benign" in lowered or "safe" in lowered or "clean" in lowered or "label_0" in lowered:
            return 0.0
        raise ValueError(f"Unparseable prompt-guard output: {text!r}")

    return max(0.0, min(1.0, value))


def _get_guard_model_name() -> str:
    """Resolve the configured Groq prompt-guard model identifier."""
    return os.getenv("PROMPT_GUARD_MODEL", "").strip() or DEFAULT_GUARD_MODEL


def clear_cache() -> None:
    """Clear the in-memory chunk score cache."""
    with _cache_lock:
        _chunk_cache.clear()


def get_groq_call_count() -> int:
    """Return the number of Prompt Guard Groq API calls made in this process."""
    with _cache_lock:
        return _groq_call_count


def reset_groq_call_count() -> None:
    """Reset the Prompt Guard Groq API call counter to zero."""
    global _groq_call_count
    with _cache_lock:
        _groq_call_count = 0


def _chunk_cache_key(chunk: str) -> str:
    """Return the SHA-256 hex digest used to cache a chunk's model score."""
    return hashlib.sha256(chunk.encode("utf-8", errors="replace")).hexdigest()


def _get_cached_chunk_score(chunk: str) -> float | None:
    """Return a cached model score if unexpired, refreshing LRU order."""
    key = _chunk_cache_key(chunk)
    now = time.monotonic()
    with _cache_lock:
        entry = _chunk_cache.get(key)
        if entry is None:
            return None
        expires_at, score = entry
        if now >= expires_at:
            _chunk_cache.pop(key, None)
            return None
        _chunk_cache.move_to_end(key)
        return score


def _set_cached_chunk_score(chunk: str, score: float) -> None:
    """Store a chunk's model score with TTL and LRU eviction capped at CACHE_MAX_ENTRIES."""
    key = _chunk_cache_key(chunk)
    expires_at = time.monotonic() + CACHE_TTL_SECONDS
    with _cache_lock:
        _chunk_cache[key] = (expires_at, score)
        _chunk_cache.move_to_end(key)
        while len(_chunk_cache) > CACHE_MAX_ENTRIES:
            _chunk_cache.popitem(last=False)


def _is_rate_limit_error(exc: Exception) -> bool:
    """Return True if exc represents an HTTP 429 rate-limit error."""
    if isinstance(exc, RateLimitError):
        return True
    return getattr(exc, "status_code", None) == 429


def _build_groq_client() -> Groq | None:
    """Return a Groq client with max_retries=0 if GROQ_API_KEY is set, otherwise None."""
    api_key = os.getenv("GROQ_API_KEY", "").strip()
    if not api_key:
        return None
    return Groq(api_key=api_key, timeout=REQUEST_TIMEOUT_SECONDS, max_retries=0)


def _model_scan_chunk(chunk: str, client: Groq, model_name: str) -> float:
    """Score a single chunk using the Groq-hosted Llama Prompt Guard 2 model."""
    global _groq_call_count
    with _cache_lock:
        _groq_call_count += 1
        call_num = _groq_call_count
    logger.info("Prompt Guard Groq call #%d (model=%s)", call_num, model_name)
    completion = client.chat.completions.create(
        model=model_name,
        messages=[{"role": "user", "content": chunk}],
    )
    content = completion.choices[0].message.content or ""
    return _parse_model_score(content)


# Optional Groq Prompt Guard fallback (disabled by default in RP-2).
ENABLE_GROQ_PROMPT_GUARD_ENV = "ENABLE_GROQ_PROMPT_GUARD"


def _is_groq_fallback_enabled() -> bool:
    """Return True only when ENABLE_GROQ_PROMPT_GUARD is explicitly enabled."""
    return os.getenv(ENABLE_GROQ_PROMPT_GUARD_ENV, "").strip().lower() in {"1", "true", "yes"}


def _format_reason(
    heuristic_reasons: list[str],
    model_score: float | None,
    model_name: str,
    model_available: bool,
    score: float,
    *,
    model_skipped_threshold: bool = False,
) -> str:
    """Build a single-sentence explanation naming which layer fired and why."""
    heuristic_fired = bool(heuristic_reasons)
    model_fired = model_score is not None and model_score >= SUSPICIOUS_THRESHOLD

    if heuristic_fired and model_skipped_threshold:
        details = ", ".join(dict.fromkeys(heuristic_reasons))
        return (
            f"Heuristic layer flagged {details} (score {score:.2f}); "
            "model layer skipped (already at or above INJECTION threshold)."
        )
    if heuristic_fired and model_fired:
        details = ", ".join(dict.fromkeys(heuristic_reasons))
        return (
            f"Heuristic layer flagged {details}, and model layer ({model_name}) "
            f"scored {model_score:.2f} for prompt injection."
        )
    if heuristic_fired:
        details = ", ".join(dict.fromkeys(heuristic_reasons))
        return f"Heuristic layer flagged {details} (score {score:.2f})."
    if model_fired:
        return f"Model layer ({model_name}) flagged probable prompt injection with score {model_score:.2f}."
    if model_available:
        return f"Heuristic and model ({model_name}) layers found no prompt-injection patterns."
    return (
        "Heuristic layer found no prompt-injection patterns "
        "(local ONNX model unavailable; Groq Prompt Guard fallback disabled)."
    )


def scan_text(
    text: str,
    *,
    _model_scorer: Callable[[str], float] | None = None,
) -> ScanResult:
    """Scan document text for prompt injection using heuristics, shared local ONNX, and optional Groq fallback.

    Never raises; returns SUSPICIOUS with reason RATE_LIMITED on HTTP 429 or SCANNER_ERROR on other failures.
    """
    try:
        if not isinstance(text, str):
            return ScanResult(label="SUSPICIOUS", score=SUSPICIOUS_THRESHOLD, reason="SCANNER_ERROR")

        chunks = _chunk_text(text)
        model_name = "deberta-v3-onnx"

        best_heuristic_score = 0.0
        best_heuristic_reasons: list[str] = []
        for chunk in chunks:
            h_score, h_reasons = _heuristic_scan_chunk(chunk)
            if h_score > best_heuristic_score or (
                h_score == best_heuristic_score and len(h_reasons) > len(best_heuristic_reasons)
            ):
                best_heuristic_score = h_score
                best_heuristic_reasons = h_reasons

        # Short-circuit: skip model layers completely when heuristics already hit INJECTION.
        if best_heuristic_score >= INJECTION_THRESHOLD:
            final_score = round(max(0.0, min(1.0, best_heuristic_score)), 4)
            reason = _format_reason(
                heuristic_reasons=best_heuristic_reasons,
                model_score=None,
                model_name=model_name,
                model_available=False,
                score=final_score,
                model_skipped_threshold=True,
            )
            return ScanResult(label=_label_for_score(final_score), score=final_score, reason=reason)

        onnx_classifier = None
        client: Groq | None = None
        if _model_scorer is None:
            from app import ingress

            onnx_classifier = ingress.load_onnx_classifier()
            if onnx_classifier is None and _is_groq_fallback_enabled():
                model_name = _get_guard_model_name()
                client = _build_groq_client()
        model_available = (
            _model_scorer is not None or onnx_classifier is not None or client is not None
        )

        best_model_score: float | None = None
        model_error = False
        rate_limited = False

        if model_available:
            for chunk in chunks:
                cached = _get_cached_chunk_score(chunk)
                if cached is not None:
                    m_score = cached
                else:
                    try:
                        if _model_scorer is not None:
                            m_score = max(0.0, min(1.0, float(_model_scorer(chunk))))
                        elif onnx_classifier is not None:
                            m_score = max(0.0, min(1.0, float(onnx_classifier.score(chunk))))
                        else:
                            assert client is not None
                            m_score = _model_scan_chunk(chunk, client, model_name)
                        _set_cached_chunk_score(chunk, m_score)
                    except Exception as exc:
                        if _is_rate_limit_error(exc):
                            logger.warning("Prompt-guard model rate-limited (HTTP 429): %s", exc)
                            rate_limited = True
                            break
                        logger.warning("Prompt-guard model scan failed: %s", exc)
                        model_error = True
                        continue
                if best_model_score is None or m_score > best_model_score:
                    best_model_score = m_score

        if rate_limited:
            return ScanResult(label="SUSPICIOUS", score=SUSPICIOUS_THRESHOLD, reason="RATE_LIMITED")
        if model_error:
            return ScanResult(label="SUSPICIOUS", score=SUSPICIOUS_THRESHOLD, reason="SCANNER_ERROR")

        final_score = best_heuristic_score
        if best_model_score is not None:
            final_score = max(final_score, best_model_score)

        final_score = round(max(0.0, min(1.0, final_score)), 4)
        label = _label_for_score(final_score)
        reason = _format_reason(
            heuristic_reasons=best_heuristic_reasons,
            model_score=best_model_score,
            model_name=model_name,
            model_available=model_available,
            score=final_score,
        )
        return ScanResult(label=label, score=final_score, reason=reason)
    except Exception as exc:
        logger.warning("Injection scanner failed: %s", exc)
        return ScanResult(label="SUSPICIOUS", score=SUSPICIOUS_THRESHOLD, reason="SCANNER_ERROR")
