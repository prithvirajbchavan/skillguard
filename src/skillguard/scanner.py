"""The single entry point used by every front end."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import replace
from urllib.parse import urlparse

from . import __version__
from .config import Config
from .detectors.base import all_detectors
from .limits import DEFAULT_LIMITS, Limits
from .llm_hook import LLMReviewer
from .loader import load, load_bytes, load_text
from .models import Finding, ScanResult, Severity, Skill
from .scoring import compute_score, compute_verdict


def scan_skill(
    skill: Skill, cfg: Config | None = None, reviewer: LLMReviewer | None = None
) -> ScanResult:
    """Run every detector over an already-loaded skill."""
    cfg = cfg or Config()
    findings: list[Finding] = []
    for det in all_detectors():
        findings.extend(det.scan(skill))
    if reviewer is not None:  # optional hook, disabled by default
        findings.extend(reviewer.review(skill, findings))
    findings = _post_process(findings, cfg)
    score = compute_score(findings, cfg)
    stats = {
        "files_scanned": sum(1 for f in skill.files if f.text is not None),
        "files_total": len(skill.files),
        "bytes": sum(f.size for f in skill.files),
        "mcp_servers": len(skill.mcp_servers),
    }
    return ScanResult(
        skill_name=skill.name,
        kind=skill.kind,
        findings=findings,
        score=score,
        verdict=compute_verdict(findings, score, cfg),
        stats=stats,
        version=__version__,
    )


def _post_process(findings: list[Finding], cfg: Config) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple] = set()
    for f in findings:
        if f.rule_id in cfg.disabled_rules:
            continue
        if any(fnmatch.fnmatch(f.file, pat) for pat in cfg.ignore_paths):
            continue
        if f.rule_id == "SG-NET-002" and cfg.allow_domains and _allowed_host(f.evidence, cfg):
            continue
        if f.rule_id in cfg.severity_overrides:
            f = replace(f, severity=cfg.severity_overrides[f.rule_id])
        key = (f.rule_id, f.file, f.line, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    out.sort(key=lambda x: (-x.severity, x.category, x.file, x.line or 0, x.rule_id))
    return out


def _allowed_host(evidence: str, cfg: Config) -> bool:
    host = (urlparse(evidence.strip()).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in cfg.allow_domains)


def scan_path(
    path: str | os.PathLike[str],
    cfg: Config | None = None,
    limits: Limits = DEFAULT_LIMITS,
    reviewer: LLMReviewer | None = None,
) -> ScanResult:
    result = scan_skill(load(path, limits), cfg, reviewer)
    p = os.fspath(path)
    if os.path.isdir(p):
        base = p
    elif p.lower().endswith(".zip"):
        base = None
    else:
        base = os.path.dirname(p) or "."
    if base is not None:
        base = os.path.relpath(base) if os.path.isabs(base) else os.path.normpath(base)
        result.base_path = base.replace(os.sep, "/")
    return result


def scan_bytes(
    data: bytes,
    filename: str,
    cfg: Config | None = None,
    limits: Limits = DEFAULT_LIMITS,
) -> ScanResult:
    return scan_skill(load_bytes(data, filename, limits), cfg)


def scan_text(text: str, cfg: Config | None = None, limits: Limits = DEFAULT_LIMITS) -> ScanResult:
    return scan_skill(load_text(text, limits=limits), cfg)


__all__ = ["Severity", "scan_bytes", "scan_path", "scan_skill", "scan_text"]
