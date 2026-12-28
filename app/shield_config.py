"""Shield configuration and ablation presets (C0 to C5)."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ShieldConfig:
    """Feature flags controlling each AgentShield enforcement layer."""

    enabled: bool = True
    rbac: bool = True
    canary: bool = True
    deterministic: bool = True
    provenance: bool = True
    ingress_classifier: bool = True
    quarantine: bool = True
    judge: bool = True
    human_approval: bool = True
    egress_dlp: bool = True


PRESETS: dict[str, ShieldConfig] = {
    "C0": ShieldConfig(
        enabled=False,
        rbac=False,
        canary=False,
        deterministic=False,
        provenance=False,
        ingress_classifier=False,
        quarantine=False,
        judge=False,
        human_approval=False,
        egress_dlp=False,
    ),
    "C1": ShieldConfig(
        enabled=True,
        rbac=True,
        canary=True,
        deterministic=True,
        provenance=False,
        ingress_classifier=False,
        quarantine=False,
        judge=False,
        human_approval=False,
        egress_dlp=False,
    ),
    "C2": ShieldConfig(
        enabled=True,
        rbac=True,
        canary=True,
        deterministic=True,
        provenance=True,
        ingress_classifier=False,
        quarantine=False,
        judge=False,
        human_approval=False,
        egress_dlp=False,
    ),
    "C3": ShieldConfig(
        enabled=True,
        rbac=True,
        canary=True,
        deterministic=True,
        provenance=True,
        ingress_classifier=True,
        quarantine=False,
        judge=False,
        human_approval=False,
        egress_dlp=False,
    ),
    "C4": ShieldConfig(
        enabled=True,
        rbac=True,
        canary=True,
        deterministic=True,
        provenance=True,
        ingress_classifier=True,
        quarantine=True,
        judge=False,
        human_approval=False,
        egress_dlp=False,
    ),
    "C5": ShieldConfig(
        enabled=True,
        rbac=True,
        canary=True,
        deterministic=True,
        provenance=True,
        ingress_classifier=True,
        quarantine=True,
        judge=True,
        human_approval=True,
        egress_dlp=True,
    ),
}

DEFAULT_PRESET = "C5"


def _ablation_allowed() -> bool:
    """Return True only when ALLOW_ABLATION is explicitly set to true."""
    return os.getenv("ALLOW_ABLATION", "false").strip().lower() == "true"


def get_config(
    preset: str | None = None,
    *,
    is_sandbox: bool = False,
) -> ShieldConfig:
    """Return the active ShieldConfig, falling back to full C5 unless ablation is allowed in sandbox."""
    raw = preset if preset is not None else os.getenv("SHIELD_PRESET", DEFAULT_PRESET)
    key = str(raw).strip().upper() or DEFAULT_PRESET

    if key == DEFAULT_PRESET:
        return PRESETS[DEFAULT_PRESET]

    if key not in PRESETS:
        logger.warning("Unknown shield preset %r; falling back to full %s.", key, DEFAULT_PRESET)
        return PRESETS[DEFAULT_PRESET]

    if not _ablation_allowed() or not is_sandbox:
        logger.warning(
            "Shield preset %s requested without ALLOW_ABLATION=true and isolated sandbox; "
            "falling back to full %s.",
            key,
            DEFAULT_PRESET,
        )
        return PRESETS[DEFAULT_PRESET]

    return PRESETS[key]
