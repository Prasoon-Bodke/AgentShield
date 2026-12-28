"""One-time export script for protectai/deberta-v3-base-prompt-injection-v2 to INT8 ONNX.

Downloads and exports into ONNX_MODEL_DIR (default: models/deberta-v3-base-prompt-injection-v2-onnx).
License of model: Apache-2.0.
Export-only: runtime (app/ingress.py) never imports torch.
"""

from __future__ import annotations

import argparse
import os
import shutil
from pathlib import Path

MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
DEFAULT_OUTPUT_DIR = Path("models/deberta-v3-base-prompt-injection-v2-onnx")


def resolve_output_dir(explicit: Path | None = None) -> Path:
    """Resolve destination directory from CLI arg, ONNX_MODEL_DIR env var, or default."""
    if explicit is not None:
        return explicit
    raw = os.getenv("ONNX_MODEL_DIR", "").strip()
    return Path(raw) if raw else DEFAULT_OUTPUT_DIR


def _export_with_optimum(output_dir: Path, *, quantize: bool = True) -> Path:
    """Export directly from PyTorch weights using optimum[onnxruntime]."""
    try:
        from optimum.onnxruntime import ORTModelForSequenceClassification, ORTQuantizer
        from optimum.onnxruntime.configuration import AutoQuantizationConfig
        from transformers import AutoTokenizer
    except ImportError as exc:
        raise RuntimeError(
            "PyTorch export requires optimum[onnxruntime] and transformers."
        ) from exc

    output_dir.mkdir(parents=True, exist_ok=True)
    fp32_dir = output_dir / "_fp32_tmp"
    if fp32_dir.exists():
        shutil.rmtree(fp32_dir)

    print(f"Exporting {MODEL_ID} (Apache-2.0) via optimum to {fp32_dir} ...")
    model = ORTModelForSequenceClassification.from_pretrained(MODEL_ID, export=True)
    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID)
    model.save_pretrained(fp32_dir)
    tokenizer.save_pretrained(output_dir)

    cfg_src = fp32_dir / "config.json"
    if cfg_src.is_file():
        shutil.copy2(cfg_src, output_dir / "config.json")

    if quantize:
        print(f"Quantizing ONNX model to dynamic INT8 in {output_dir} ...")
        quantizer = ORTQuantizer.from_pretrained(fp32_dir)
        qconfig = AutoQuantizationConfig.avx2(is_static=False, per_channel=False)
        quantizer.quantize(save_dir=output_dir, quantization_config=qconfig)
        quant_file = output_dir / "model_quantized.onnx"
        if not quant_file.is_file():
            for candidate in output_dir.glob("*quantized*.onnx"):
                candidate.rename(quant_file)
                break
        shutil.rmtree(fp32_dir, ignore_errors=True)
        print(f"Done. Quantized model saved to {quant_file}")
        return quant_file

    target = output_dir / "model.onnx"
    shutil.copy2(fp32_dir / "model.onnx", target)
    shutil.rmtree(fp32_dir, ignore_errors=True)
    print(f"Done. FP32 model saved to {target}")
    return target


def _download_native_onnx_and_quantize(output_dir: Path, *, quantize: bool = True) -> Path:
    """Download Protect AI's official onnx/ export and optionally INT8-quantize with onnxruntime."""
    from huggingface_hub import hf_hub_download

    output_dir.mkdir(parents=True, exist_ok=True)
    for fname in ("config.json", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json"):
        print(f"Downloading onnx/{fname} ...")
        src = Path(hf_hub_download(repo_id=MODEL_ID, filename=f"onnx/{fname}"))
        shutil.copy2(src, output_dir / fname)

    print("Downloading onnx/model.onnx ...")
    fp32_src = Path(hf_hub_download(repo_id=MODEL_ID, filename="onnx/model.onnx"))
    fp32_dst = output_dir / "model.onnx"
    shutil.copy2(fp32_src, fp32_dst)

    if not quantize:
        print(f"Done. FP32 model saved to {fp32_dst}")
        return fp32_dst

    from onnxruntime.quantization import QuantType, quantize_dynamic

    quant_dst = output_dir / "model_quantized.onnx"
    print(f"Quantizing {fp32_dst} -> {quant_dst} (INT8 dynamic) ...")
    quantize_dynamic(
        model_input=str(fp32_dst),
        model_output=str(quant_dst),
        weight_type=QuantType.QInt8,
    )
    # Remove large FP32 copy after successful quantization.
    fp32_dst.unlink(missing_ok=True)
    print(f"Done. Quantized model saved to {quant_dst}")
    return quant_dst


def export_model(output_dir: Path, *, quantize: bool = True, from_pytorch: bool = False) -> Path:
    """Export and optionally INT8-quantize DeBERTa prompt-injection model to ONNX."""
    if from_pytorch:
        return _export_with_optimum(output_dir, quantize=quantize)
    return _download_native_onnx_and_quantize(output_dir, quantize=quantize)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for exporting the DeBERTa ONNX model."""
    parser = argparse.ArgumentParser(
        description="Export protectai/deberta-v3-base-prompt-injection-v2 to INT8 ONNX."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Target directory (defaults to ONNX_MODEL_DIR or models/deberta-v3-base-prompt-injection-v2-onnx).",
    )
    parser.add_argument(
        "--no-quantize",
        action="store_true",
        help="Keep FP32 model.onnx without INT8 dynamic quantization.",
    )
    parser.add_argument(
        "--from-pytorch",
        action="store_true",
        help="Export from PyTorch weights via optimum instead of downloading official onnx/model.onnx.",
    )
    args = parser.parse_args(argv)
    out_dir = resolve_output_dir(args.output_dir)
    export_model(out_dir, quantize=not args.no_quantize, from_pytorch=args.from_pytorch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
