"""Report renderers. ``render(result, fmt)`` returns a string."""

from __future__ import annotations

from ..models import ScanResult
from .json_ import to_dict, to_json
from .markdown import to_markdown
from .sarif import to_sarif

__all__ = ["render", "to_dict", "to_json", "to_markdown", "to_sarif"]


def render(result: ScanResult, fmt: str) -> str:
    if fmt == "json":
        return to_json(result)
    if fmt == "markdown":
        return to_markdown(result)
    if fmt == "sarif":
        return to_sarif(result)
    raise ValueError(f"Unknown report format: {fmt!r}")
