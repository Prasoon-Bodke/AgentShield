"""Smoke test verifying every module under app/ imports cleanly."""

from __future__ import annotations

import importlib
import pkgutil

import app


def test_import_all_app_modules() -> None:
    """Import every module inside the app package."""
    module_names = sorted(
        f"app.{module_info.name}"
        for module_info in pkgutil.iter_modules(app.__path__)
    )
    assert len(module_names) >= 14
    for name in module_names:
        module = importlib.import_module(name)
        assert module is not None
