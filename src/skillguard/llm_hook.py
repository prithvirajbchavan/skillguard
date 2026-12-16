"""OPTIONAL, disabled-by-default hook for a future LLM-based reviewer.

This is an *interface only*. skillguard ships no implementation and makes no
network calls. A third party could implement :class:`LLMReviewer` and pass it to
``scan(..., reviewer=my_reviewer)`` to add extra findings after the rule-based pass.
"""

from __future__ import annotations

from typing import Protocol

from .models import Finding, Skill


class LLMReviewer(Protocol):
    """Receives the skill and existing findings, returns *additional* findings."""

    def review(self, skill: Skill, findings: list[Finding]) -> list[Finding]: ...
