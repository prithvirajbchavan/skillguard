"""Stable JSON report. Schema documented in docs/schema.md (schema_version 1.0)."""

from __future__ import annotations

import json
from typing import Any

from ..models import ScanResult

SCHEMA_VERSION = "1.0"


def to_dict(result: ScanResult) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "skillguard", "version": result.version},
        "target": {"name": result.skill_name, "kind": result.kind},
        "verdict": result.verdict,
        "score": result.score,
        "summary": {"total": len(result.findings), "by_severity": result.counts()},
        "stats": result.stats,
        "findings": [f.to_dict() for f in result.findings],
    }


def to_json(result: ScanResult) -> str:
    return json.dumps(to_dict(result), indent=2, ensure_ascii=False)
