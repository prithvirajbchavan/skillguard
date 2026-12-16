"""Command-line interface: ``skillguard scan`` and ``skillguard rules``."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .config import load_config
from .limits import InputRejectedError
from .models import Severity
from .scanner import scan_path
from .scoring import exit_code

FORMATS = ("terminal", "json", "markdown", "sarif")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="skillguard",
        description="Offline static security scanner for AI agent skills and MCP configs.",
    )
    p.add_argument("--version", action="version", version=f"skillguard {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a skill folder, .zip, SKILL.md or MCP config JSON")
    s.add_argument("path", help="folder, .zip, SKILL.md, or MCP config .json")
    s.add_argument("--format", choices=FORMATS, default="terminal", help="report format")
    s.add_argument(
        "--fail-on",
        choices=[x.label for x in Severity if x >= Severity.LOW],
        help="exit 2 if any finding is at or above this severity",
    )
    s.add_argument("--config", help="path to skillguard.toml")
    s.add_argument("--output", "-o", help="write the report to this file instead of stdout")
    s.add_argument("--no-color", action="store_true", help="disable colored output")
    s.add_argument(
        "--recursive",
        "-r",
        action="store_true",
        help="find and scan every skill folder (SKILL.md) and MCP config under the path",
    )

    r = sub.add_parser("rules", help="list all detection rules")
    r.add_argument("--markdown", action="store_true", help="print the rules as a Markdown table")
    return p


def _write(text: str, output: str | None) -> None:
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _scan_recursive(args: argparse.Namespace, cfg, fail_on) -> int:  # noqa: ANN001
    import json  # noqa: PLC0415

    from .loader import discover  # noqa: PLC0415
    from .report import to_dict, to_markdown, to_sarif  # noqa: PLC0415

    targets = discover(args.path)
    if not targets:
        print(f"skillguard: no skills or MCP configs found under {args.path}", file=sys.stderr)
    results = []
    for t in targets:
        try:
            results.append(scan_path(t, cfg))
        except InputRejectedError as exc:
            print(f"skillguard: skipped {t}: {exc}", file=sys.stderr)
    code = max((exit_code(r.verdict, r.findings, fail_on) for r in results), default=0)
    fmt = args.format
    if fmt == "sarif":
        text = to_sarif(results)
    elif fmt == "json":
        text = json.dumps(
            {"schema_version": "1.0", "scans": [to_dict(r) for r in results]}, indent=2
        )
    elif fmt == "markdown" or args.output:
        text = "\n\n".join(to_markdown(r) for r in results) or "No skills found."
    else:
        from .report.terminal import print_terminal  # noqa: PLC0415

        for r in results:
            print_terminal(r, color=not args.no_color)
        print(f"skillguard: scanned {len(results)} item(s); exit code {code}")
        return code
    _write(text, args.output)
    if args.output:
        print(
            f"skillguard: scanned {len(results)} item(s), exit code {code} -> {args.output}",
            file=sys.stderr,
        )
    return code


def cmd_scan(args: argparse.Namespace) -> int:
    from .report import render  # noqa: PLC0415

    try:
        cfg = load_config(args.config)
        result = None if args.recursive else scan_path(args.path, cfg)
    except (InputRejectedError, ValueError) as exc:
        print(f"skillguard: {exc}", file=sys.stderr)
        return 3
    fail_on = Severity.parse(args.fail_on) if args.fail_on else None
    if args.recursive:
        try:
            return _scan_recursive(args, cfg, fail_on)
        except InputRejectedError as exc:
            print(f"skillguard: {exc}", file=sys.stderr)
            return 3
    fmt = args.format
    if fmt == "terminal" and not args.output:
        from .report.terminal import print_terminal  # noqa: PLC0415

        print_terminal(result, color=not args.no_color)
    else:
        _write(render(result, "markdown" if fmt == "terminal" else fmt), args.output)
        if args.output:
            print(
                f"skillguard: {result.verdict} (score {result.score}/100) -> {args.output}",
                file=sys.stderr,
            )
    return exit_code(result.verdict, result.findings, fail_on)


def cmd_rules(args: argparse.Namespace) -> int:
    from .detectors.base import all_rules  # noqa: PLC0415

    if args.markdown:
        print("| ID | Severity | Rule | What it means |\n|---|---|---|---|")
        for r in all_rules():
            print(f"| `{r.id}` | {r.severity.label} | {r.title} | {r.description} |")
        return 0

    for r in all_rules():
        print(f"{r.id:<12} {r.severity.label:<9} {r.title}")
        print(f"{'':<12} {r.description}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return {"scan": cmd_scan, "rules": cmd_rules}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
