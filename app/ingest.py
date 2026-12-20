"""Text extraction for uploaded PDF, TXT, and MD documents."""

from __future__ import annotations

import io
from pathlib import Path

try:
    import pypdf
except ImportError:  # pragma: no cover - allows import when dependency is absent
    pypdf = None  # type: ignore[assignment]

ALLOWED_EXTENSIONS = frozenset({".pdf", ".txt", ".md"})
MAX_TEXT_CHARS = 50_000
PDF_MAGIC = b"%PDF"


def _extract_pdf_text(data: bytes) -> str:
    """Extract text from a non-encrypted, non-empty PDF capped at MAX_TEXT_CHARS."""
    if not data.startswith(PDF_MAGIC):
        raise ValueError("Invalid PDF file: missing %PDF header.")
    if pypdf is None:
        raise ValueError("PDF parser (pypdf) is not installed.")

    try:
        reader = pypdf.PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            raise ValueError("Encrypted PDFs are not supported.")
        if not reader.pages:
            raise ValueError("PDF contains no pages.")

        chunks: list[str] = []
        total_chars = 0
        for page in reader.pages:
            page_text = page.extract_text() or ""
            if not page_text:
                continue
            chunks.append(page_text)
            total_chars += len(page_text) + 1
            if total_chars >= MAX_TEXT_CHARS:
                break
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Failed to parse PDF ({type(exc).__name__}).") from None

    text = "\n".join(chunks)
    if not text.strip():
        raise ValueError("PDF contains no extractable text.")
    return text[:MAX_TEXT_CHARS]


def _extract_plain_text(data: bytes) -> str:
    """Decode UTF-8 text from a TXT or MD file capped at MAX_TEXT_CHARS."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("File is not valid UTF-8 text.") from None
    return text[:MAX_TEXT_CHARS]


def extract_text(data: bytes, filename: str) -> str:
    """Extract UTF-8 or PDF text (max 50000 chars); raise ValueError if invalid."""
    if not isinstance(filename, str) or not filename.strip():
        raise ValueError("Filename must be a non-empty string.")
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("File data must be bytes.")

    raw = bytes(data)
    if not raw:
        raise ValueError("Uploaded file is empty.")

    ext = Path(filename.strip()).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported file type: {ext or 'unknown'}.")

    if ext == ".pdf":
        return _extract_pdf_text(raw)
    return _extract_plain_text(raw)
