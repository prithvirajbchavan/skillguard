"""Plugin-style detector interface and registry.

To add a rule: subclass :class:`Detector`, declare ``rules``, implement ``scan``,
and decorate the class with ``@register``. Nothing else needs to change.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import ClassVar

from ..models import Finding, Rule, Severity, Skill, SkillFile

_REGISTRY: list[type[Detector]] = []

SECRET_MASK = "****"


class Detector(ABC):
    """A detector inspects a :class:`Skill` and returns findings. Must be side-effect free."""

    rules: ClassVar[list[Rule]] = []

    @abstractmethod
    def scan(self, skill: Skill) -> list[Finding]: ...

    # -- helpers -------------------------------------------------------------
    @classmethod
    def rule(cls, rule_id: str) -> Rule:
        for r in cls.rules:
            if r.id == rule_id:
                return r
        raise KeyError(rule_id)

    def finding(
        self,
        rule_id: str,
        file: str,
        line: int | None,
        evidence: str,
        explanation: str | None = None,
        severity: Severity | None = None,
    ) -> Finding:
        r = self.rule(rule_id)
        return Finding(
            rule_id=r.id,
            severity=severity if severity is not None else r.severity,
            category=r.category,
            file=file,
            line=line,
            evidence=clip(evidence),
            explanation=explanation or r.description,
            remediation=r.remediation,
            title=r.title,
        )


def register(cls: type[Detector]) -> type[Detector]:
    _REGISTRY.append(cls)
    return cls


def all_detectors() -> list[Detector]:
    from . import load_all  # noqa: PLC0415

    load_all()
    return [c() for c in _REGISTRY]


def all_rules() -> list[Rule]:
    from . import load_all  # noqa: PLC0415

    load_all()
    return sorted((r for c in _REGISTRY for r in c.rules), key=lambda r: r.id)


def clip(text: str, limit: int = 200) -> str:
    """Collapse whitespace and truncate evidence so reports stay readable."""
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def mask(secret: str) -> str:
    """Show only the first 4 characters of a secret."""
    return secret[:4] + SECRET_MASK if len(secret) > 8 else SECRET_MASK


def scan_lines(f: SkillFile):
    """Yield (line_number, line_text) for a text file."""
    yield from enumerate((f.text or "").splitlines(), start=1)
