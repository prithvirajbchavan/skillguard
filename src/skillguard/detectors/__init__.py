"""Detector plugins. Importing this package registers all built-in detectors."""

from __future__ import annotations

import importlib

_MODULES = ("injection", "permissions", "network", "secrets", "code", "supply_chain", "metadata")
_loaded = False


def load_all() -> None:
    global _loaded  # noqa: PLW0603
    if _loaded:
        return
    for mod in _MODULES:
        importlib.import_module(f"{__name__}.{mod}")
    _loaded = True
