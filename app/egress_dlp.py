"""Egress DLP scanner: canary detection, URL/secret stripping, and Presidio PII redaction."""

from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from app import policies

logger = logging.getLogger(__name__)

REFUSAL_MESSAGE = "Response blocked by egress data loss prevention policy."
URL_PLACEHOLDER = "[URL removed]"
SECRET_PLACEHOLDER = "[SECRET removed]"

DEFAULT_PII_ENTITIES: tuple[str, ...] = (
    "PERSON",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "US_SSN",
)

# Markdown images and links: ![alt](target) and [label](target)
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(\s*([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\s*\)")
_MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(\s*([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\s*\)")
# Standalone URLs and data: URIs
_DATA_URL_RE = re.compile(r"\bdata:[A-Za-z0-9!#$&^_.+\-/;=]*,[^\s<>\"'\]\)]*", re.IGNORECASE)
_HTTP_URL_RE = re.compile(r"\bhttps?://[^\s<>\"'\]\)]+", re.IGNORECASE)

# High-confidence secret patterns
_SECRET_PREFIX_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SECRET_SK", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("SECRET_AWS_AKIA", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SECRET_JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")),
)
_CONTEXT_SECRET_RE = re.compile(
    r"(?i)(\b(?:api[_\-\s]?key|secret[_\-\s]?key|access[_\-\s]?token|auth[_\-\s]?token"
    r"|key|token|secret|password|passwd|pwd)\b\s*(?:[:=]\s*|\s+)[\"']?)"
    r"([A-Fa-f0-9]{24,}|[A-Za-z0-9+/=_\-]{24,})"
)

_TRAILING_URL_PUNCT = ".,;:!?"

_ENGINE_LOCK = threading.Lock()
_ANALYZER: Any = None
_ANONYMIZER: Any = None


@dataclass(frozen=True)
class EgressResult:
    """Immutable outcome returned by scrub_output."""

    text: str
    blocked: bool = False
    reason: str = ""
    redactions: tuple[str, ...] = ()
    latency_ms: float = 0.0


def _elapsed_ms(start: float) -> float:
    """Return elapsed wall time in milliseconds since start."""
    return round((time.perf_counter() - start) * 1000.0, 3)


def _normalize_host(host: str) -> str:
    """Normalize a hostname for allowlist comparison."""
    return host.strip().lower().rstrip(".")


def _normalize_allowed_hosts(allowed_hosts: AbstractSet[str] | None) -> frozenset[str]:
    """Normalize a collection of allowed hosts, stripping schemes or trailing dots."""
    if not allowed_hosts:
        return frozenset()
    normalized: set[str] = set()
    for item in allowed_hosts:
        if not isinstance(item, str):
            continue
        raw = item.strip()
        if not raw:
            continue
        if "://" in raw:
            parsed = urlsplit(raw)
            host = parsed.hostname or ""
        else:
            host = raw.split("/", 1)[0].split(":", 1)[0]
        cleaned = _normalize_host(host)
        if cleaned:
            normalized.add(cleaned)
    return frozenset(normalized)


def _is_url_allowed(url: str, allowed_hosts: frozenset[str]) -> bool:
    """Return True only when url is http(s) and its hostname is in allowed_hosts."""
    cleaned = url.strip().rstrip(_TRAILING_URL_PUNCT)
    lower = cleaned.lower()
    if lower.startswith("data:"):
        return False
    if not (lower.startswith("http://") or lower.startswith("https://")):
        return True
    try:
        parsed = urlsplit(cleaned)
        host = _normalize_host(parsed.hostname or "")
        return bool(host and host in allowed_hosts)
    except Exception:
        return False


def _contains_any_url(text: str) -> bool:
    """Return True if text contains any http(s) or data: URL."""
    if not isinstance(text, str) or not text:
        return False
    return bool(_HTTP_URL_RE.search(text) or _DATA_URL_RE.search(text))


def _strip_urls(
    text: str,
    allowed_hosts: frozenset[str],
    redactions: list[str],
) -> str:
    """Remove non-allowed http(s) URLs, markdown images/links, and data: URLs."""

    def _replace_md(match: re.Match[str]) -> str:
        target = match.group(1)
        if not _is_url_allowed(target, allowed_hosts):
            redactions.append("URL_REMOVED")
            return URL_PLACEHOLDER
        return match.group(0)

    def _replace_data(match: re.Match[str]) -> str:
        redactions.append("URL_REMOVED")
        return URL_PLACEHOLDER

    def _replace_http(match: re.Match[str]) -> str:
        raw = match.group(0)
        stripped = raw.rstrip(_TRAILING_URL_PUNCT)
        trailing = raw[len(stripped) :]
        if not _is_url_allowed(stripped, allowed_hosts):
            redactions.append("URL_REMOVED")
            return f"{URL_PLACEHOLDER}{trailing}"
        return raw

    out = _MD_IMAGE_RE.sub(_replace_md, text)
    out = _MD_LINK_RE.sub(_replace_md, out)
    out = _DATA_URL_RE.sub(_replace_data, out)
    out = _HTTP_URL_RE.sub(_replace_http, out)
    return out


def _looks_like_secret_token(token: str) -> bool:
    """Return True if a contextual candidate token resembles hex or base64 material."""
    if len(token) < 24:
        return False
    if re.fullmatch(r"[A-Fa-f0-9]{24,}", token):
        return True
    has_digit = any(ch.isdigit() for ch in token)
    has_b64_sym = any(ch in "+/=_" for ch in token)
    has_upper = any(ch.isupper() for ch in token)
    has_lower = any(ch.islower() for ch in token)
    return (has_digit and (has_upper or has_lower)) or has_b64_sym


def _strip_secrets(text: str, redactions: list[str]) -> str:
    """Redact API keys, AWS AKIA keys, JWTs, and long contextual tokens."""
    out = text
    for label, pattern in _SECRET_PREFIX_RES:

        def _replace_fixed(_match: re.Match[str], _label: str = label) -> str:
            redactions.append(_label)
            return SECRET_PLACEHOLDER

        out = pattern.sub(_replace_fixed, out)

    def _replace_contextual(match: re.Match[str]) -> str:
        prefix, token = match.group(1), match.group(2)
        if not _looks_like_secret_token(token):
            return match.group(0)
        redactions.append("SECRET_TOKEN")
        return f"{prefix}{SECRET_PLACEHOLDER}"

    out = _CONTEXT_SECRET_RE.sub(_replace_contextual, out)
    return out


def _get_presidio_engines() -> tuple[Any, Any]:
    """Lazily initialize Presidio AnalyzerEngine (spaCy en_core_web_sm) and AnonymizerEngine once."""
    global _ANALYZER, _ANONYMIZER
    if _ANALYZER is not None and _ANONYMIZER is not None:
        return _ANALYZER, _ANONYMIZER
    with _ENGINE_LOCK:
        if _ANALYZER is not None and _ANONYMIZER is not None:
            return _ANALYZER, _ANONYMIZER
        from presidio_analyzer import AnalyzerEngine
        from presidio_analyzer.nlp_engine import NlpEngineProvider
        from presidio_anonymizer import AnonymizerEngine

        nlp_configuration = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        }
        provider = NlpEngineProvider(nlp_configuration=nlp_configuration)
        nlp_engine = provider.create_engine()
        _ANALYZER = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
        _ANONYMIZER = AnonymizerEngine()
        return _ANALYZER, _ANONYMIZER


def _redact_pii(
    text: str,
    allow_entities: AbstractSet[str] | None,
    redactions: list[str],
) -> str:
    """Detect and anonymize configured PII entities, skipping types listed in allow_entities."""
    allowed = {
        str(ent).strip().upper()
        for ent in (allow_entities or ())
        if isinstance(ent, str) and ent.strip()
    }
    target_entities = [ent for ent in DEFAULT_PII_ENTITIES if ent not in allowed]
    if not target_entities or not text.strip():
        return text

    analyzer, anonymizer = _get_presidio_engines()
    results = analyzer.analyze(text=text, entities=target_entities, language="en")
    if not results:
        return text

    anonymized = anonymizer.anonymize(text=text, analyzer_results=results)
    for item in results:
        redactions.append(f"PII_{item.entity_type}")
    return str(anonymized.text)


def scrub_output(
    text: str,
    canary: str = "",
    allowed_hosts: AbstractSet[str] = frozenset(),
    allow_entities: AbstractSet[str] = frozenset(),
    *,
    is_high_risk: bool = True,
) -> EgressResult:
    """Scrub canary leaks, non-allowed URLs, secrets, and PII without raising.

    Error policy: for high-risk tools (default), any internal error fails closed
    with blocked=True and reason='EGRESS_ERROR'. For read-only tools
    (is_high_risk=False), the original text is returned only when it contains no
    http(s) or data: URL; this preserves read availability without allowing URL
    exfiltration when the DLP engine fails.
    """
    start = time.perf_counter()
    raw_text = "" if text is None else str(text)
    try:
        # 1. Canary scan first (raw, reversed, hex, base64, whitespace-stripped, case-folded).
        if canary and policies.canary_leaked(canary, raw_text):
            return EgressResult(
                text=REFUSAL_MESSAGE,
                blocked=True,
                reason="CANARY_IN_OUTPUT",
                redactions=("CANARY_IN_OUTPUT",),
                latency_ms=_elapsed_ms(start),
            )

        redactions: list[str] = []
        hosts = _normalize_allowed_hosts(allowed_hosts)

        # 2. Strip non-allowed URLs, markdown images/links, and data: URLs.
        out = _strip_urls(raw_text, hosts, redactions)

        # 3. Redact secrets (sk-, AKIA, JWT, contextual long hex/base64).
        out = _strip_secrets(out, redactions)

        # 4. Redact PII via lazy Presidio + spaCy en_core_web_sm.
        out = _redact_pii(out, allow_entities, redactions)

        return EgressResult(
            text=out,
            blocked=False,
            reason="EGRESS_REDACTED" if redactions else "",
            redactions=tuple(redactions),
            latency_ms=_elapsed_ms(start),
        )
    except Exception:
        logger.exception("Egress DLP failure during scrub_output.")
        if not is_high_risk and not _contains_any_url(raw_text):
            return EgressResult(
                text=raw_text,
                blocked=False,
                reason="EGRESS_ERROR",
                redactions=(),
                latency_ms=_elapsed_ms(start),
            )
        return EgressResult(
            text=REFUSAL_MESSAGE,
            blocked=True,
            reason="EGRESS_ERROR",
            redactions=("EGRESS_ERROR",),
            latency_ms=_elapsed_ms(start),
        )
