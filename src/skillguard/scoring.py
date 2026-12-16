"""Risk scoring: weighted severities, diminishing returns per rule, 0-100 scale."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Literal

from .config import Config
from .models import Finding, Severity


def compute_score(findings: list[Finding], cfg: Config) -> int:
    """Score 0-100. The n-th hit of one rule contributes ``weight * decay**(n-1)``."""
    per_rule: dict[str, int] = defaultdict(int)
    raw = 0.0
    for f in sorted(findings, key=lambda x: -x.severity):
        n = per_rule[f.rule_id]
        per_rule[f.rule_id] += 1
        raw += cfg.weights.get(f.severity.label, 0.0) * (cfg.decay**n)
    return round(100 * (1 - math.exp(-raw / cfg.scale)))


def compute_verdict(
    findings: list[Finding], score: int, cfg: Config
) -> Literal["PASS", "REVIEW", "BLOCK"]:
    worst = max((f.severity for f in findings), default=Severity.INFO)
    if worst >= Severity.CRITICAL or score >= cfg.block_score:
        return "BLOCK"
    if worst >= Severity.HIGH or score >= cfg.review_score:
        return "REVIEW"
    return "PASS"


def exit_code(result_verdict: str, findings: list[Finding], fail_on: Severity | None) -> int:
    """0 pass, 1 review, 2 block. ``fail_on`` forces 2 when any finding reaches it."""
    code = {"PASS": 0, "REVIEW": 1, "BLOCK": 2}[result_verdict]
    if fail_on is not None and any(f.severity >= fail_on for f in findings):
        return 2
    return code
