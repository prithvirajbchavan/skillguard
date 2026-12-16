"""Core data models shared by every front end (CLI, web app, GitHub Action)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Literal


class Severity(IntEnum):
    """Ordered severity levels. Higher is worse."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str | Severity) -> Severity:
        if isinstance(value, Severity):
            return value
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.label for s in cls)
            raise ValueError(f"Unknown severity {value!r}. Use one of: {valid}.") from exc


@dataclass(frozen=True)
class Rule:
    """Static metadata describing one detection rule."""

    id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    """One security-relevant observation in one place."""

    rule_id: str
    severity: Severity
    category: str
    file: str
    line: int | None
    evidence: str
    explanation: str
    remediation: str
    title: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "evidence": self.evidence,
            "explanation": self.explanation,
            "remediation": self.remediation,
        }


@dataclass
class SkillFile:
    """A file inside the scanned input. Content is only ever read as text."""

    path: str
    size: int
    text: str | None = None
    is_binary: bool = False
    oversized: bool = False
    head: bytes = b""  # first bytes, kept for binary-type identification only

    @property
    def suffix(self) -> str:
        name = self.path.rsplit("/", 1)[-1]
        return ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    def line_of(self, offset: int) -> int:
        """1-based line number of a character offset."""
        return (self.text or "").count("\n", 0, offset) + 1

    def line_text(self, line: int) -> str:
        lines = (self.text or "").splitlines()
        return lines[line - 1] if 1 <= line <= len(lines) else ""


@dataclass
class LoadNote:
    """Something the loader skipped or noticed (symlink, unreadable file...)."""

    path: str
    message: str


@dataclass
class McpServer:
    """One server entry from an MCP config."""

    name: str
    file: str
    config: dict[str, Any]


@dataclass
class Skill:
    """Everything the detectors can see. Pure data, never executed."""

    name: str
    kind: Literal["skill", "single_md", "mcp_config"]
    files: list[SkillFile] = field(default_factory=list)
    frontmatter: dict[str, Any] = field(default_factory=dict)
    frontmatter_error: str | None = None
    skill_md_path: str | None = None
    body: str = ""
    body_offset_line: int = 0
    mcp_servers: list[McpServer] = field(default_factory=list)
    notes: list[LoadNote] = field(default_factory=list)

    @property
    def description(self) -> str:
        value = self.frontmatter.get("description", "")
        return value if isinstance(value, str) else str(value)

    def iter_text(self, suffixes: tuple[str, ...] | None = None) -> Iterator[SkillFile]:
        for f in self.files:
            if f.text is None:
                continue
            if suffixes is None or f.suffix in suffixes:
                yield f

    def get(self, path: str) -> SkillFile | None:
        return next((f for f in self.files if f.path == path), None)


@dataclass
class ScanResult:
    """Output of a scan: findings plus score and verdict."""

    skill_name: str
    kind: str
    findings: list[Finding]
    score: int
    verdict: Literal["PASS", "REVIEW", "BLOCK"]
    stats: dict[str, Any]
    version: str
    base_path: str | None = None  # where finding paths are rooted (for SARIF URIs)

    def counts(self) -> dict[str, int]:
        out = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            out[f.severity.label] += 1
        return out
