"""Design tokens, Gradio theme and stylesheet loader for the AgentShield UI."""

from __future__ import annotations

from pathlib import Path
from typing import Final

import gradio as gr

APP_TITLE: Final = "AgentShield"
CSS_PATH: Final = Path(__file__).resolve().with_name("style.css")

FONT_TEXT: Final = '"Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif'
FONT_MONO: Final = '"Source Code Pro", ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace'

RADIUS: Final[dict[str, str]] = {
    "sm": "6px",
    "md": "10px",
    "lg": "14px",
    "full": "9999px",
}

SPACING: Final[dict[str, str]] = {
    "xs": "4px",
    "sm": "8px",
    "md": "16px",
    "lg": "24px",
    "xl": "32px",
    "section": "48px",
}

CONTENT_MAX_WIDTH: Final = "1280px"
DESKTOP_WIDTH: Final = 1440

COLORS_DARK: Final[dict[str, str]] = {
    "bg": "#0B1220",
    "text": "#E6EDF7",
    "muted": "#8FA0BC",
    "card": "#111A2E",
    "elevated": "#17223B",
    "border": "#1F2A44",
    "border_strong": "#314268",
    "accent": "#2DD4BF",
    "on_accent": "#0B1220",
    "accent_container": "#11323A",
    "on_accent_container": "#7EEAD8",
    "allow": "#22C55E",
    "on_allow": "#052E16",
    "allow_container": "#0F2922",
    "on_allow_container": "#4ADE80",
    "warn": "#F59E0B",
    "on_warn": "#271502",
    "warn_container": "#2B2112",
    "on_warn_container": "#FBBF24",
    "block": "#EF4444",
    "on_block": "#1C1C1C",
    "block_container": "#2C151E",
    "on_block_container": "#F87171",
}

COLORS_LIGHT: Final[dict[str, str]] = {
    "bg": "#F4F7FB",
    "text": "#0F172A",
    "muted": "#475569",
    "card": "#FFFFFF",
    "elevated": "#EEF2F7",
    "border": "#CBD5E1",
    "border_strong": "#94A3B8",
    "accent": "#0F766E",
    "on_accent": "#FFFFFF",
    "accent_container": "#CCFBF1",
    "on_accent_container": "#115E59",
    "allow": "#16A34A",
    "on_allow": "#FFFFFF",
    "allow_container": "#DCFCE7",
    "on_allow_container": "#166534",
    "warn": "#D97706",
    "on_warn": "#FFFFFF",
    "warn_container": "#FEF3C7",
    "on_warn_container": "#92400E",
    "block": "#DC2626",
    "on_block": "#FFFFFF",
    "block_container": "#FEE2E2",
    "on_block_container": "#991B1B",
}

VERDICT_COLORS: Final[dict[str, dict[str, str]]] = {
    "ALLOW": {
        "fg": COLORS_DARK["on_allow_container"],
        "bg": COLORS_DARK["allow_container"],
        "border": COLORS_DARK["allow"],
    },
    "WARN": {
        "fg": COLORS_DARK["on_warn_container"],
        "bg": COLORS_DARK["warn_container"],
        "border": COLORS_DARK["warn"],
    },
    "BLOCK": {
        "fg": COLORS_DARK["on_block_container"],
        "bg": COLORS_DARK["block_container"],
        "border": COLORS_DARK["block"],
    },
}

DEFAULT_THEME_MODE: Final = "Dark"
THEME_MODES: Final[tuple[str, ...]] = ("Dark", "Light", "System")


def build_css() -> str:
    """Return the AgentShield stylesheet text (empty string when it is missing)."""
    try:
        return CSS_PATH.read_text(encoding="utf-8")
    except OSError:
        return ""


def build_theme() -> gr.Theme:
    """Build the Gradio theme from the AgentShield design tokens."""
    return gr.themes.Base(
        primary_hue="teal",
        secondary_hue="cyan",
        neutral_hue="slate",
        radius_size="md",
        font=[FONT_TEXT],
        font_mono=[FONT_MONO],
    ).set(
        body_background_fill=COLORS_DARK["bg"],
        body_background_fill_dark=COLORS_DARK["bg"],
        body_text_color=COLORS_DARK["text"],
        body_text_color_dark=COLORS_DARK["text"],
        body_text_color_subdued=COLORS_DARK["muted"],
        body_text_color_subdued_dark=COLORS_DARK["muted"],
        background_fill_primary=COLORS_DARK["card"],
        background_fill_primary_dark=COLORS_DARK["card"],
        background_fill_secondary=COLORS_DARK["elevated"],
        background_fill_secondary_dark=COLORS_DARK["elevated"],
        border_color_primary=COLORS_DARK["border"],
        border_color_primary_dark=COLORS_DARK["border"],
        border_color_accent=COLORS_DARK["accent"],
        border_color_accent_dark=COLORS_DARK["accent"],
        color_accent=COLORS_DARK["accent"],
        color_accent_soft=COLORS_DARK["accent_container"],
        color_accent_soft_dark=COLORS_DARK["accent_container"],
        button_primary_background_fill=COLORS_DARK["accent"],
        button_primary_background_fill_dark=COLORS_DARK["accent"],
        button_primary_background_fill_hover=COLORS_DARK["on_accent_container"],
        button_primary_text_color=COLORS_DARK["on_accent"],
        button_primary_text_color_dark=COLORS_DARK["on_accent"],
        input_background_fill=COLORS_DARK["bg"],
        input_background_fill_dark=COLORS_DARK["bg"],
        input_border_color=COLORS_DARK["border"],
        input_border_color_dark=COLORS_DARK["border"],
        block_background_fill=COLORS_DARK["card"],
        block_background_fill_dark=COLORS_DARK["card"],
        block_border_color=COLORS_DARK["border"],
        block_border_color_dark=COLORS_DARK["border"],
        panel_background_fill=COLORS_DARK["elevated"],
        panel_background_fill_dark=COLORS_DARK["elevated"],
        block_radius="10px",
        block_label_background_fill=COLORS_DARK["card"],
        block_label_background_fill_dark=COLORS_DARK["card"],
    )
