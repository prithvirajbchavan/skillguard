"""Colored terminal summary. Uses ``rich`` when installed, plain ANSI otherwise."""

from __future__ import annotations

import sys
from typing import TextIO

from ..models import ScanResult, Severity

ANSI = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
VERDICT_ANSI = {"PASS": "\033[1;32m", "REVIEW": "\033[1;33m", "BLOCK": "\033[1;31m"}
RICH_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
ICON = {"PASS": "✔", "REVIEW": "▲", "BLOCK": "✖"}
RESET = "\033[0m"


def print_terminal(result: ScanResult, color: bool = True, file: TextIO | None = None) -> None:
    file = file or sys.stdout
    try:
        from rich.console import Console  # noqa: PLC0415

        _print_rich(result, Console(file=file, no_color=not color, highlight=False))
    except ImportError:
        _print_plain(result, color and file.isatty(), file)


def _print_rich(result: ScanResult, console) -> None:  # noqa: ANN001
    from rich.markup import escape  # noqa: PLC0415
    from rich.panel import Panel  # noqa: PLC0415

    vstyle = {"PASS": "bold green", "REVIEW": "bold yellow", "BLOCK": "bold red"}[result.verdict]
    counts = "  ".join(f"{k}: {v}" for k, v in result.counts().items() if v)
    body = (
        f"[{vstyle}]{ICON[result.verdict]} {result.verdict}[/]   "
        f"risk score [bold]{result.score}[/]/100\n"
        f"{escape(counts) if counts else 'no findings'}"
    )
    console.print(Panel(body, title=f"skillguard · {escape(result.skill_name)}", expand=False))
    for f in result.findings:
        style = RICH_STYLE[f.severity]
        loc = f"{f.file}:{f.line}" if f.line else f.file
        console.print(
            f"[{style}] {f.severity.label.upper()} [/] [bold]{f.rule_id}[/] {escape(f.title)}"
        )
        console.print(f"   [dim]{escape(loc)}[/]")
        console.print(f"   {escape(f.evidence)}")
        console.print(f"   [green]fix:[/] {escape(f.remediation)}\n")
    if not result.findings:
        console.print("No findings. (Static analysis is not a guarantee: see README limitations.)")


def _print_plain(result: ScanResult, color: bool, file: TextIO) -> None:
    def c(code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    p = lambda s="": print(s, file=file)  # noqa: E731
    p(c(VERDICT_ANSI[result.verdict], f"{ICON[result.verdict]} {result.verdict}")
      + f"  risk score {result.score}/100  ({result.skill_name})")  # fmt: skip
    counts = "  ".join(f"{k}: {v}" for k, v in result.counts().items() if v)
    p(counts or "no findings")
    p()
    for f in result.findings:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        p(f"{c(ANSI[f.severity], f' {f.severity.label.upper()} ')} {f.rule_id} {f.title}")
        p(f"   {loc}")
        p(f"   {f.evidence}")
        p(f"   fix: {f.remediation}")
        p()
