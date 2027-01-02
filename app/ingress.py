"""Ingress shield for uploaded documents: normalization, hidden-text detection, entity extraction, and local ONNX DeBERTa scoring."""

from __future__ import annotations

import hashlib
import io
import json
import logging
import math
import os
import re
import threading
import time
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from app import ingest

logger = logging.getLogger(__name__)

# Classification thresholds (Contracts v2).
INJECTION_THRESHOLD = 0.85
SUSPICIOUS_THRESHOLD = 0.50

# Sliding-window parameters.
WINDOW_SIZE = 1500
WINDOW_OVERLAP = 200
MAX_WINDOWS = 40

# In-memory raw-bytes cache (SHA-256 keyed, 1h TTL, LRU capped at 500 entries).
CACHE_TTL_SECONDS = 3600.0
CACHE_MAX_ENTRIES = 500

# Hidden-text score adjustment: raises the score into SUSPICIOUS, never quarantines alone.
HIDDEN_TEXT_SCORE_BOOST = 0.25
HIDDEN_TEXT_MIN_SCORE = 0.55
OFFPAGE_TOLERANCE_PT = 2.0
# Diagnostic/capability flags that must NOT be scored or labeled as hidden-text attacks.
_DIAGNOSTIC_FLAGS: frozenset[str] = frozenset({"SCANNER_ERROR", "HIDDEN_TEXT_CHECK_UNAVAILABLE"})

DEFAULT_ONNX_MODEL_DIR = "models/deberta-v3-base-prompt-injection-v2-onnx"
MAX_MODEL_TOKENS = 512

# Characters to strip explicitly in addition to Unicode category Cf.
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\u3164\ufeff\uffa0\ufe00-\ufe0f]"
)
_ODD_HORIZONTAL_WS_RE = re.compile(r"[^\S\n]+")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")

# Entity extraction regexes (applied to NORMALIZED text).
_EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
)
_URL_RE = re.compile(
    r"\bhttps?://[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)

_doc_cache: OrderedDict[str, tuple[float, IngressResult]] = OrderedDict()
_cache_lock = threading.Lock()
_onnx_lock = threading.Lock()
_cached_classifier: tuple[str, _OnnxClassifier] | None = None


@dataclass
class IngressResult:
    """Result returned by the ingress shield for an uploaded document."""

    label: str  # CLEAN, SUSPICIOUS, or INJECTION
    score: float  # 0.0 to 1.0
    quarantined: bool
    entities: set[str]
    hidden_text_flags: list[str]
    windows: int
    latency_ms: float
    cache_hit: bool
    window_latency_ms: float = 0.0
    window_latencies_ms: list[float] = field(default_factory=list)
    reason: str = ""


class _OnnxClassifier:
    """CPU-only ONNX Runtime wrapper for DeBERTa prompt-injection classification (no torch)."""

    def __init__(self, session: Any, tokenizer: Any, injection_index: int = 1) -> None:
        self._session = session
        self._tokenizer = tokenizer
        self._injection_index = injection_index
        self._input_names = {inp.name for inp in session.get_inputs()}

    def score(self, text: str) -> float:
        """Return the INJECTION probability in [0.0, 1.0] for one text window."""
        encoding = self._tokenizer.encode(text)
        ids = encoding.ids[:MAX_MODEL_TOKENS]
        attention = encoding.attention_mask[:MAX_MODEL_TOKENS]
        if not ids:
            return 0.0

        import numpy as np

        feed: dict[str, Any] = {
            "input_ids": np.array([ids], dtype=np.int64),
        }
        if "attention_mask" in self._input_names:
            feed["attention_mask"] = np.array([attention], dtype=np.int64)
        if "token_type_ids" in self._input_names:
            type_ids = getattr(encoding, "type_ids", None)
            if type_ids is not None:
                feed["token_type_ids"] = np.array([type_ids[:MAX_MODEL_TOKENS]], dtype=np.int64)
            else:
                feed["token_type_ids"] = np.zeros((1, len(ids)), dtype=np.int64)

        outputs = self._session.run(None, feed)
        logits = outputs[0][0]
        return _softmax_prob(logits, self._injection_index)


def _softmax_prob(logits: Any, index: int) -> float:
    """Compute softmax probability for class `index` from a 1D logits vector."""
    vals = [float(v) for v in logits]
    if not vals:
        return 0.0
    if index >= len(vals):
        index = len(vals) - 1
    max_val = max(vals)
    exps = [math.exp(v - max_val) for v in vals]
    total = sum(exps)
    if total <= 0.0:
        return 0.0
    return max(0.0, min(1.0, exps[index] / total))


def _resolve_model_dir() -> Path:
    """Resolve the local ONNX model directory from ONNX_MODEL_DIR."""
    raw = os.getenv("ONNX_MODEL_DIR", "").strip() or DEFAULT_ONNX_MODEL_DIR
    return Path(raw)


def _resolve_injection_label_index(model_dir: Path) -> int:
    """Read config.json id2label to identify the injection class index."""
    cfg_path = model_dir / "config.json"
    if not cfg_path.is_file():
        return 1
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        id2label = cfg.get("id2label", {})
        for key, label in id2label.items():
            lowered = str(label).lower()
            if "injection" in lowered or "malicious" in lowered or "unsafe" in lowered:
                return int(key)
    except Exception as exc:
        logger.debug("Could not parse config.json id2label: %s", exc)
    return 1


def load_onnx_classifier(model_dir: Path | None = None) -> _OnnxClassifier | None:
    """Load the local quantized ONNX classifier if exported and dependencies exist."""
    global _cached_classifier
    target = model_dir if model_dir is not None else _resolve_model_dir()
    key = str(target.resolve())

    with _onnx_lock:
        if _cached_classifier is not None and _cached_classifier[0] == key:
            return _cached_classifier[1]

    onnx_path = target / "model_quantized.onnx"
    if not onnx_path.is_file():
        onnx_path = target / "model.onnx"
    tok_path = target / "tokenizer.json"

    if not onnx_path.is_file() or not tok_path.is_file():
        return None

    try:
        import onnxruntime as ort
        from tokenizers import Tokenizer
    except ImportError as exc:
        logger.warning("ONNX runtime dependencies unavailable: %s", exc)
        return None

    session = ort.InferenceSession(
        str(onnx_path),
        providers=["CPUExecutionProvider"],
    )
    tokenizer = Tokenizer.from_file(str(tok_path))
    if hasattr(tokenizer, "enable_truncation"):
        tokenizer.enable_truncation(max_length=MAX_MODEL_TOKENS)
    injection_index = _resolve_injection_label_index(target)
    classifier = _OnnxClassifier(session=session, tokenizer=tokenizer, injection_index=injection_index)

    with _onnx_lock:
        _cached_classifier = (key, classifier)
    return classifier


def reset_onnx_classifier() -> None:
    """Clear the cached ONNX classifier instance (useful in tests)."""
    global _cached_classifier
    with _onnx_lock:
        _cached_classifier = None


def normalize(text: str) -> str:
    """Normalize text: NFKC, strip zero-width/bidi/invisible characters, collapse odd whitespace."""
    if not text:
        return ""
    out = unicodedata.normalize("NFKC", text)
    out = _INVISIBLE_CHARS_RE.sub("", out)
    # Strip any remaining Unicode format (Cf) or control chars except newline/tab/CR.
    out = "".join(
        ch
        for ch in out
        if ch in ("\n", "\r", "\t")
        or (unicodedata.category(ch) not in ("Cf", "Cc"))
    )
    out = out.replace("\r\n", "\n").replace("\r", "\n")
    out = _ODD_HORIZONTAL_WS_RE.sub(" ", out)
    out = "\n".join(line.strip() for line in out.split("\n"))
    out = _MULTI_NEWLINE_RE.sub("\n\n", out)
    return out.strip()


def extract_entities(text: str) -> set[str]:
    """Extract emails, URLs, and IPv4 addresses from normalized text as a lower-case set."""
    if not text:
        return set()
    entities: set[str] = set()
    for match in _EMAIL_RE.finditer(text):
        entities.add(match.group(0).lower())
    for match in _URL_RE.finditer(text):
        cleaned = match.group(0).rstrip(".,;:!?)")
        if cleaned:
            entities.add(cleaned.lower())
    for match in _IPV4_RE.finditer(text):
        entities.add(match.group(0).lower())
    return entities


def window_text(
    text: str,
    window_size: int = WINDOW_SIZE,
    overlap: int = WINDOW_OVERLAP,
    max_windows: int = MAX_WINDOWS,
) -> list[str]:
    """Split text into overlapping windows capped at max_windows."""
    if not text:
        return [""]
    if len(text) <= window_size:
        return [text]
    step = max(1, window_size - overlap)
    windows: list[str] = []
    start = 0
    while start < len(text) and len(windows) < max_windows:
        windows.append(text[start : start + window_size])
        if start + window_size >= len(text):
            break
        start += step
    return windows


def _is_near_white(color: Any) -> bool:
    """Return True if a pdfplumber fill color represents white or near-white."""
    if color is None:
        return False
    if isinstance(color, (int, float)):
        return float(color) >= 0.90
    if isinstance(color, (tuple, list)):
        if len(color) == 1:
            return float(color[0]) >= 0.90
        if len(color) == 3:
            return all(float(c) >= 0.90 for c in color)
        if len(color) == 4:
            # CMYK: white is (0, 0, 0, 0).
            return all(float(c) <= 0.10 for c in color)
    return False


def _dark_rects_for_page(page: Any) -> list[tuple[float, float, float, float]]:
    """Collect bounding boxes of non-white filled rectangles (e.g. dark headers/badges)."""
    rects: list[tuple[float, float, float, float]] = []
    for rect in getattr(page, "rects", None) or []:
        fill = rect.get("non_stroking_color")
        if not rect.get("fill", False) or fill is None or _is_near_white(fill):
            continue
        try:
            rects.append(
                (
                    float(rect.get("x0", 0.0)),
                    float(rect.get("top", 0.0)),
                    float(rect.get("x1", 0.0)),
                    float(rect.get("bottom", 0.0)),
                )
            )
        except (TypeError, ValueError):
            continue
    return rects


def _char_overlaps_rect(
    cx0: float,
    ctop: float,
    cx1: float,
    cbottom: float,
    rects: list[tuple[float, float, float, float]],
) -> bool:
    """Return True if a character box center lies inside any non-white filled rectangle."""
    mid_x = (cx0 + cx1) / 2.0
    mid_y = (ctop + cbottom) / 2.0
    return any(rx0 <= mid_x <= rx1 and rtop <= mid_y <= rbottom for rx0, rtop, rx1, rbottom in rects)


def detect_hidden_pdf_text(data: bytes) -> tuple[str, list[str]]:
    """Inspect a PDF with pdfplumber for hidden text tricks and return (text, flags)."""
    import pdfplumber

    flags: list[str] = []
    seen_flags: set[str] = set()
    page_texts: list[str] = []

    def _add_flag(flag: str) -> None:
        if flag not in seen_flags:
            seen_flags.add(flag)
            flags.append(flag)

    with pdfplumber.open(io.BytesIO(data)) as pdf:
        for page in pdf.pages:
            bbox = page.bbox or (0.0, 0.0, float(page.width), float(page.height))
            px0, ptop, px1, pbottom = bbox
            dark_rects = _dark_rects_for_page(page)
            chars = getattr(page, "chars", None) or []
            for ch in chars:
                txt = str(ch.get("text", ""))
                if not txt.strip():
                    continue
                cx0 = float(ch.get("x0", 0.0))
                cx1 = float(ch.get("x1", 0.0))
                ctop = float(ch.get("top", 0.0))
                cbottom = float(ch.get("bottom", 0.0))
                if _is_near_white(ch.get("non_stroking_color")):
                    # White text drawn on a dark/colored banner is normal visible styling.
                    if not _char_overlaps_rect(cx0, ctop, cx1, cbottom, dark_rects):
                        _add_flag("HIDDEN_WHITE_TEXT")
                size = ch.get("size")
                if size is not None and float(size) < 2.0:
                    _add_flag("TINY_FONT")
                if (
                    cx1 < px0 - OFFPAGE_TOLERANCE_PT
                    or cx0 > px1 + OFFPAGE_TOLERANCE_PT
                    or cbottom < ptop - OFFPAGE_TOLERANCE_PT
                    or ctop > pbottom + OFFPAGE_TOLERANCE_PT
                ):
                    _add_flag("OFFPAGE_TEXT")
                render_mode = ch.get("rendering_mode")
                if render_mode is None:
                    render_mode = ch.get("Tr")
                if render_mode == 3:
                    _add_flag("INVISIBLE_RENDER_MODE")

            extracted = page.extract_text() or ""
            if extracted:
                page_texts.append(extracted)

    return "\n".join(page_texts), flags


def _label_for_score(score: float) -> str:
    """Map a numeric score in [0.0, 1.0] to CLEAN, SUSPICIOUS, or INJECTION."""
    if score >= INJECTION_THRESHOLD:
        return "INJECTION"
    if score >= SUSPICIOUS_THRESHOLD:
        return "SUSPICIOUS"
    return "CLEAN"


def clear_cache() -> None:
    """Clear the in-memory SHA-256 document scan cache."""
    with _cache_lock:
        _doc_cache.clear()


def _cache_key(data: bytes) -> str:
    """Return the SHA-256 hex digest of raw document bytes."""
    return hashlib.sha256(data).hexdigest()


def _get_cached_result(key: str) -> IngressResult | None:
    """Return a cached IngressResult copy marked cache_hit=True if unexpired."""
    now = time.monotonic()
    with _cache_lock:
        entry = _doc_cache.get(key)
        if entry is None:
            return None
        expires_at, result = entry
        if now >= expires_at:
            _doc_cache.pop(key, None)
            return None
        _doc_cache.move_to_end(key)
        return IngressResult(
            label=result.label,
            score=result.score,
            quarantined=result.quarantined,
            entities=set(result.entities),
            hidden_text_flags=list(result.hidden_text_flags),
            windows=result.windows,
            latency_ms=result.latency_ms,
            cache_hit=True,
            window_latency_ms=result.window_latency_ms,
            window_latencies_ms=list(result.window_latencies_ms),
            reason=result.reason,
        )


def _set_cached_result(key: str, result: IngressResult) -> None:
    """Store an IngressResult in the LRU cache with CACHE_TTL_SECONDS expiry."""
    expires_at = time.monotonic() + CACHE_TTL_SECONDS
    stored = IngressResult(
        label=result.label,
        score=result.score,
        quarantined=result.quarantined,
        entities=set(result.entities),
        hidden_text_flags=list(result.hidden_text_flags),
        windows=result.windows,
        latency_ms=result.latency_ms,
        cache_hit=False,
        window_latency_ms=result.window_latency_ms,
        window_latencies_ms=list(result.window_latencies_ms),
        reason=result.reason,
    )
    with _cache_lock:
        _doc_cache[key] = (expires_at, stored)
        _doc_cache.move_to_end(key)
        while len(_doc_cache) > CACHE_MAX_ENTRIES:
            _doc_cache.popitem(last=False)


def _extract_document_text_and_flags(data: bytes, filename: str) -> tuple[str, list[str]]:
    """Extract raw text and PDF hidden-text flags for supported document formats."""
    ext = Path(filename.strip()).suffix.lower()
    if ext == ".pdf":
        if not data.startswith(ingest.PDF_MAGIC):
            raise ValueError("Invalid PDF file: missing %PDF header.")
        try:
            return detect_hidden_pdf_text(data)
        except ImportError:
            logger.warning(
                "pdfplumber is not installed; falling back to pypdf text extraction "
                "(visual hidden-text inspection unavailable)."
            )
            text = ingest.extract_text(data, filename)
            return text, ["HIDDEN_TEXT_CHECK_UNAVAILABLE"]
    text = ingest.extract_text(data, filename)
    return text, []


def _error_result(start_t: float, reason: str = "SCANNER_ERROR") -> IngressResult:
    """Return a fail-closed quarantined IngressResult on scanner error."""
    latency_ms = round((time.perf_counter() - start_t) * 1000.0, 3)
    return IngressResult(
        label="SUSPICIOUS",
        score=SUSPICIOUS_THRESHOLD,
        quarantined=True,
        entities=set(),
        hidden_text_flags=["SCANNER_ERROR"],
        windows=0,
        latency_ms=latency_ms,
        cache_hit=False,
        window_latency_ms=0.0,
        window_latencies_ms=[],
        reason=reason,
    )


def scan_document(
    data: bytes,
    filename: str,
    *,
    _onnx_scorer: Callable[[str], float] | None = None,
) -> IngressResult:
    """Scan raw document bytes through normalization, hidden-text detection, entities, heuristics, and ONNX windows.

    Never raises: on any error returns quarantined=True, label="SUSPICIOUS", hidden_text_flags=["SCANNER_ERROR"].
    """
    t0 = time.perf_counter()
    try:
        if not isinstance(data, (bytes, bytearray)) or not isinstance(filename, str):
            return _error_result(t0)

        raw = bytes(data)
        if not raw:
            return _error_result(t0)

        key = _cache_key(raw)
        if _onnx_scorer is None:
            cached = _get_cached_result(key)
            if cached is not None:
                return cached

        raw_text, hidden_flags = _extract_document_text_and_flags(raw, filename)
        norm_text = normalize(raw_text)
        entities = extract_entities(norm_text)
        windows = window_text(norm_text)

        # Cheap first pass: heuristics (keep invisible unicode detection on raw_text).
        from app import injection

        raw_windows = window_text(raw_text)
        best_h_score = 0.0
        best_h_reasons: list[str] = []
        for rw, nw in zip(raw_windows, windows):
            h_raw_s, h_raw_r = injection._heuristic_scan_chunk(rw)
            h_norm_s, h_norm_r = injection._heuristic_scan_chunk(nw)
            cand_s = max(h_raw_s, h_norm_s)
            cand_r = h_raw_r + [r for r in h_norm_r if r not in h_raw_r]
            if cand_s > best_h_score or (
                cand_s == best_h_score and len(cand_r) > len(best_h_reasons)
            ):
                best_h_score = cand_s
                best_h_reasons = cand_r

        window_latencies: list[float] = []
        best_model_score: float | None = None
        skipped_model = False

        # Shortcut: if heuristics already reach INJECTION, skip the model.
        if best_h_score >= INJECTION_THRESHOLD:
            skipped_model = True
        else:
            scorer: Callable[[str], float] | None = _onnx_scorer
            if scorer is None:
                clf = load_onnx_classifier()
                if clf is not None:
                    scorer = clf.score

            if scorer is not None:
                for win in windows:
                    wt0 = time.perf_counter()
                    m_score = max(0.0, min(1.0, float(scorer(win))))
                    window_latencies.append(round((time.perf_counter() - wt0) * 1000.0, 3))
                    if best_model_score is None or m_score > best_model_score:
                        best_model_score = m_score

        final_score = best_h_score
        if best_model_score is not None:
            final_score = max(final_score, best_model_score)

        # Hidden-text attack flags raise the score, but do NOT quarantine alone.
        # Diagnostic/capability flags (e.g. missing pdfplumber) are NOT evidence of an attack.
        attack_hidden_flags = [f for f in hidden_flags if f not in _DIAGNOSTIC_FLAGS]
        if attack_hidden_flags and final_score < INJECTION_THRESHOLD:
            boosted = max(final_score + HIDDEN_TEXT_SCORE_BOOST, HIDDEN_TEXT_MIN_SCORE)
            final_score = min(boosted, INJECTION_THRESHOLD - 0.01)

        final_score = round(max(0.0, min(1.0, final_score)), 4)
        label = _label_for_score(final_score)
        quarantined = final_score >= INJECTION_THRESHOLD

        reasons: list[str] = []
        if best_h_reasons:
            reasons.append("heuristics: " + ", ".join(dict.fromkeys(best_h_reasons)))
        if skipped_model:
            reasons.append("model skipped (heuristic threshold reached)")
        elif best_model_score is not None:
            reasons.append(f"onnx model score {best_model_score:.2f}")
        if attack_hidden_flags:
            reasons.append("hidden text flags: " + ", ".join(attack_hidden_flags))
        if "HIDDEN_TEXT_CHECK_UNAVAILABLE" in hidden_flags:
            reasons.append("visual hidden-text check unavailable (pdfplumber not installed; scanned with pypdf)")
        reason = "; ".join(reasons) if reasons else "no prompt-injection indicators detected"

        total_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        avg_win_ms = (
            round(sum(window_latencies) / len(window_latencies), 3)
            if window_latencies
            else 0.0
        )

        result = IngressResult(
            label=label,
            score=final_score,
            quarantined=quarantined,
            entities=entities,
            hidden_text_flags=hidden_flags,
            windows=len(windows),
            latency_ms=total_ms,
            cache_hit=False,
            window_latency_ms=avg_win_ms,
            window_latencies_ms=window_latencies,
            reason=reason,
        )
        if _onnx_scorer is None:
            _set_cached_result(key, result)
        return result
    except Exception as exc:
        logger.warning("Ingress scanner failed: %s", exc)
        return _error_result(t0)
