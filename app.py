"""Hugging Face Space entry point for AgentShield.

Runs the FastAPI gateway and Gradio dashboard in a single process on a single
port using ``gr.mount_gradio_app``. The FastAPI API is mounted at ``/api`` and
the Gradio dashboard is mounted at ``/`` (pointing ``API_URL`` to the local
``/api`` mount).

Models (quantized ONNX DeBERTa prompt-injection classifier and spaCy
``en_core_web_sm``) are NOT committed to Git. On first start, a background
thread checks the cache directory, downloads/prepares missing artifacts with
visible progress logs, and exposes status at ``/model-status`` so the UI can
display a loading/degraded banner. If the classifier is unavailable, ingress
fails closed and quarantines uploaded documents.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import gradio as gr
import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.responses import JSONResponse

ROOT_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=ROOT_DIR / ".env")

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("agentshield.space")

DEFAULT_PORT = int(os.getenv("PORT", "7860"))
DEFAULT_HOST = os.getenv("HOST", "0.0.0.0")
DEFAULT_API_MOUNT = "/api"
DEFAULT_HF_ONNX_REPO = os.getenv(
    "ONNX_HF_REPO_ID",
    "protectai/deberta-v3-base-prompt-injection-v2",
)
DEFAULT_SPACY_MODEL = os.getenv("SPACY_MODEL_NAME", "en_core_web_sm")


def _default_model_cache_dir() -> Path:
    raw = os.getenv("MODEL_CACHE_DIR", "").strip()
    if raw:
        return Path(raw)
    hf_home = os.getenv("HF_HOME", "").strip()
    if hf_home:
        return Path(hf_home) / "agentshield_models"
    return ROOT_DIR / "models"


def configure_runtime_env(port: int = DEFAULT_PORT) -> str:
    """Configure local single-process API_URL and model cache defaults."""
    api_url = f"http://127.0.0.1:{port}{DEFAULT_API_MOUNT}"
    os.environ.setdefault("API_URL", api_url)
    os.environ.setdefault("ONNX_MODEL_DIR", str(_default_model_cache_dir() / "deberta_onnx"))
    return os.environ["API_URL"]


@dataclass
class ModelLoadState:
    """Thread-safe status record for background model initialization."""

    status: str = "loading"  # loading | ready | unavailable
    onnx_ready: bool = False
    spacy_ready: bool = False
    message: str = "Preparing prompt-injection classifier and NLP models..."
    started_at: float = 0.0
    finished_at: float | None = None

    def to_dict(self) -> dict[str, Any]:
        elapsed = (
            (self.finished_at - self.started_at)
            if (self.finished_at is not None and self.started_at > 0)
            else (time.monotonic() - self.started_at if self.started_at > 0 else 0.0)
        )
        return {
            "status": self.status,
            "onnx_ready": self.onnx_ready,
            "spacy_ready": self.spacy_ready,
            "fail_closed": not self.onnx_ready,
            "message": self.message,
            "elapsed_seconds": round(elapsed, 2),
        }


_model_state = ModelLoadState()
_model_lock = threading.Lock()
_loader_started = False


def get_model_status() -> dict[str, Any]:
    """Return a JSON-serializable snapshot of model loading progress."""
    with _model_lock:
        return _model_state.to_dict()


def _update_model_state(**kwargs: Any) -> None:
    with _model_lock:
        for key, value in kwargs.items():
            setattr(_model_state, key, value)


def _onnx_artifacts_present(model_dir: Path) -> bool:
    onnx_ok = (model_dir / "model_quantized.onnx").is_file() or (model_dir / "model.onnx").is_file()
    tok_ok = (model_dir / "tokenizer.json").is_file()
    return onnx_ok and tok_ok


def _ensure_onnx_model(model_dir: Path) -> bool:
    """Ensure local ONNX classifier artifacts exist, downloading/exporting if absent."""
    if _onnx_artifacts_present(model_dir):
        logger.info("ONNX model already cached at %s", model_dir)
        return True

    model_dir.mkdir(parents=True, exist_ok=True)
    logger.info("ONNX model missing at %s — attempting download/export for %s", model_dir, DEFAULT_HF_ONNX_REPO)

    try:
        from huggingface_hub import snapshot_download
    except ImportError:
        logger.warning(
            "huggingface_hub not installed; cannot auto-download ONNX model. "
            "Ingress shield will fail closed (quarantine uploaded documents)."
        )
        return False

    try:
        # Prefer pre-exported ONNX files if present in the repo.
        snapshot_download(
            repo_id=DEFAULT_HF_ONNX_REPO,
            local_dir=str(model_dir),
            allow_patterns=["*.onnx", "tokenizer.json", "tokenizer_config.json", "config.json"],
        )
    except Exception as exc:
        logger.warning("ONNX snapshot download failed: %s", type(exc).__name__)

    if _onnx_artifacts_present(model_dir):
        logger.info("ONNX model downloaded to %s", model_dir)
        return True

    # Fall back to Optimum export only if installed in the environment.
    try:
        from optimum.onnxruntime import ORTModelForSequenceClassification  # noqa: F401
    except ImportError:
        logger.warning(
            "Pre-exported ONNX files not found and optimum is not installed. "
            "Ingress shield will fail closed (quarantine uploaded documents)."
        )
        return False

    try:
        logger.info("Exporting %s to ONNX in %s (first-start only)...", DEFAULT_HF_ONNX_REPO, model_dir)
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "optimum.exporters.onnx",
                "--model",
                DEFAULT_HF_ONNX_REPO,
                "--task",
                "text-classification",
                str(model_dir),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            logger.warning("ONNX export exited with code %s", proc.returncode)
            return False
    except Exception as exc:
        logger.warning("ONNX export failed: %s", type(exc).__name__)
        return False

    return _onnx_artifacts_present(model_dir)


def _ensure_spacy_model(model_name: str = DEFAULT_SPACY_MODEL) -> bool:
    """Ensure the small spaCy NLP model is installed without failing app startup."""
    try:
        import spacy
    except ImportError:
        logger.warning("spaCy is not installed; skipping %s download.", model_name)
        return False

    try:
        spacy.load(model_name)
        logger.info("spaCy model %s is already available.", model_name)
        return True
    except OSError:
        logger.info("Downloading spaCy model %s (first-start only)...", model_name)

    try:
        proc = subprocess.run(
            [sys.executable, "-m", "spacy", "download", model_name],
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            logger.info("spaCy model %s downloaded successfully.", model_name)
            return True
        logger.warning("spaCy download exited with code %s", proc.returncode)
        return False
    except Exception as exc:
        logger.warning("spaCy download failed: %s", type(exc).__name__)
        return False


def _load_models_worker() -> None:
    """Background worker that prepares ONNX + spaCy models and updates banner state."""
    _update_model_state(
        status="loading",
        started_at=time.monotonic(),
        finished_at=None,
        message="Downloading/loading ONNX DeBERTa classifier and spaCy model. Uploads fail closed (quarantined) until ready.",
    )
    model_dir = Path(os.getenv("ONNX_MODEL_DIR", str(_default_model_cache_dir() / "deberta_onnx")))

    onnx_ok = _ensure_onnx_model(model_dir)
    if onnx_ok:
        try:
            from app import ingress

            classifier = ingress.load_onnx_classifier(model_dir)
            onnx_ok = classifier is not None
        except Exception as exc:
            logger.warning("Failed to initialize ONNX classifier: %s", type(exc).__name__)
            onnx_ok = False

    spacy_ok = _ensure_spacy_model(DEFAULT_SPACY_MODEL)

    if onnx_ok and spacy_ok:
        status = "ready"
        message = "Prompt-injection ONNX classifier and spaCy model are ready."
    elif onnx_ok:
        status = "ready"
        message = "ONNX classifier ready (spaCy model unavailable; regex entity extraction remains active)."
    else:
        status = "unavailable"
        message = (
            "Ingress classifier unavailable — fail-closed mode active: "
            "uploaded documents are automatically quarantined."
        )

    _update_model_state(
        status=status,
        onnx_ready=onnx_ok,
        spacy_ready=spacy_ok,
        message=message,
        finished_at=time.monotonic(),
    )
    logger.info("Model bootstrap finished: status=%s onnx=%s spacy=%s", status, onnx_ok, spacy_ok)


def start_model_loader_async() -> threading.Thread | None:
    """Start the background model bootstrap thread once per process."""
    global _loader_started
    with _model_lock:
        if _loader_started:
            return None
        _loader_started = True
    thread = threading.Thread(target=_load_models_worker, name="agentshield-model-loader", daemon=True)
    thread.start()
    return thread


_BANNER_HEAD_HTML = """
<script>
(function () {
  function ensureBanner() {
    let el = document.getElementById("agentshield-model-banner");
    if (!el) {
      el = document.createElement("div");
      el.id = "agentshield-model-banner";
      el.style.cssText = "position:sticky;top:0;z-index:9999;padding:8px 14px;font-family:sans-serif;font-size:13px;font-weight:600;text-align:center;display:none;";
      if (document.body) document.body.prepend(el);
    }
    return el;
  }
  async function poll() {
    try {
      const resp = await fetch("/model-status");
      if (!resp.ok) return;
      const data = await resp.json();
      const el = ensureBanner();
      if (data.status === "ready" && data.onnx_ready) {
        el.style.display = "none";
        return;
      }
      el.style.display = "block";
      if (data.status === "loading") {
        el.style.background = "#fef3c7";
        el.style.color = "#92400e";
        el.style.borderBottom = "2px solid #f59e0b";
      } else {
        el.style.background = "#fee2e2";
        el.style.color = "#991b1b";
        el.style.borderBottom = "2px solid #dc2626";
      }
      el.textContent = data.message || "Model status unavailable — fail-closed mode active.";
    } catch (_) {}
  }
  setInterval(poll, 3000);
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", poll);
  } else {
    poll();
  }
})();
</script>
"""


def create_app(*, start_models: bool = True, port: int = DEFAULT_PORT) -> FastAPI:
    """Create the combined FastAPI + Gradio ASGI app for single-port deployment."""
    configure_runtime_env(port=port)

    from app.main import app as api_app
    from ui.dashboard import CUSTOM_CSS, build_dashboard, get_logo_path

    server = FastAPI(title="AgentShield Space")

    @server.get("/model-status")
    def model_status() -> JSONResponse:
        return JSONResponse(get_model_status())

    @server.get("/health")
    def space_health() -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "api_mount": DEFAULT_API_MOUNT,
                "allow_shield_off": os.getenv("ALLOW_SHIELD_OFF", "false").strip().lower() == "true",
                "allow_ablation": os.getenv("ALLOW_ABLATION", "false").strip().lower() == "true",
                "models": get_model_status(),
            }
        )

    server.mount(DEFAULT_API_MOUNT, api_app)
    demo = build_dashboard()
    logo = get_logo_path()
    server = gr.mount_gradio_app(
        server,
        demo,
        path="/",
        css=CUSTOM_CSS,
        head=_BANNER_HEAD_HTML,
        footer_links=["settings"],
        favicon_path=str(logo) if logo is not None else None,
    )

    if start_models:
        start_model_loader_async()

    return server


app = create_app(start_models=os.getenv("AGENTSHIELD_SKIP_MODEL_LOAD", "false").lower() != "true")


if __name__ == "__main__":
    uvicorn.run(app, host=DEFAULT_HOST, port=DEFAULT_PORT)
