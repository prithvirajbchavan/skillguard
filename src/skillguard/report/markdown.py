"""Shareable Markdown report."""

from __future__ import annotations

from itertools import groupby

from ..models import ScanResult, Severity

VERDICT_ICON = {"PASS": "✅", "REVIEW": "⚠️", "BLOCK": "⛔"}
SEV_ICON = {
    Severity.CRITICAL: "⛔ CRITICAL",
    Severity.HIGH: "🔺 HIGH",
    Severity.MEDIUM: "🔶 MEDIUM",
    Severity.LOW: "🔹 LOW",
    Severity.INFO: "ℹ️ INFO",
}


def _fence(text: str) -> str:
    ticks = "```"
    while ticks in text:
        ticks += "`"
    return f"{ticks}\n{text}\n{ticks}"


def to_markdown(result: ScanResult) -> str:
    out = [
        f"# skillguard report: {result.skill_name}",
        "",
        f"**Verdict: {VERDICT_ICON[result.verdict]} {result.verdict}**  |  "
        f"**Risk score: {result.score}/100**  |  skillguard {result.version}",
        "",
        "| Severity | Findings |",
        "|---|---|",
    ]
    for sev, n in result.counts().items():
        out.append(f"| {SEV_ICON[Severity.parse(sev)]} | {n} |")
    out.append("")
    if not result.findings:
        out += ["No findings. Static analysis cannot prove a skill is safe; see Limitations.", ""]
    keyfn = lambda f: f.category  # noqa: E731
    for cat, group in groupby(sorted(result.findings, key=keyfn), keyfn):
        out += [f"## {cat}", ""]
        for f in sorted(group, key=lambda x: (-x.severity, x.file, x.line or 0)):
            loc = f"`{f.file}`" + (f":{f.line}" if f.line else "")
            out += [
                f"### {SEV_ICON[f.severity]}: {f.title} ({f.rule_id})",
                "",
                f"**Where:** {loc}",
                "",
                _fence(f.evidence),
                "",
                f"**Why it matters:** {f.explanation}",
                "",
                f"**How to fix:** {f.remediation}",
                "",
            ]
    out += [
        "---",
        "*Limitations: skillguard is a static, rule-based scanner. It cannot catch every "
        "attack (heavy obfuscation, multi-file indirect flows, non-English injection phrasing, "
        "logic-level poisoning). A PASS is not a guarantee.*",
    ]
    return "\n".join(out)
