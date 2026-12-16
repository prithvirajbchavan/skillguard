"""Helpers shared by several detectors: file kinds, code units, Python AST utilities.

Everything here only *parses* text. Nothing is ever imported or executed.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from ..models import Skill, SkillFile

SCRIPT_SUFFIX = {
    ".py": "python",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".command": "shell",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".ts": "js",
    ".tsx": "js",
    ".jsx": "js",
    ".ps1": "powershell",
    ".bat": "shell",
    ".cmd": "shell",
    ".rb": "other",
    ".pl": "other",
    ".php": "other",
    ".go": "other",
    ".lua": "other",
}
DOC_SUFFIX = {".md", ".markdown", ".txt", ".rst", ".yaml", ".yml", ".json", ".toml", ".html", ""}
LANG_MAP = {
    "bash": "shell",
    "sh": "shell",
    "shell": "shell",
    "zsh": "shell",
    "console": "shell",
    "terminal": "shell",
    "python": "python",
    "py": "python",
    "python3": "python",
    "js": "js",
    "javascript": "js",
    "node": "js",
    "ts": "js",
    "typescript": "js",
    "powershell": "powershell",
    "ps1": "powershell",
    "pwsh": "powershell",
}

# Paths and names that hold credentials, keys, or private user data.
SENSITIVE_RE = re.compile(
    r"(?:\.ssh\b|\.aws\b|\.gnupg\b|\.kube\b|\.azure\b|\.netrc\b|\.git-credentials|\.npmrc\b"
    r"|\.pypirc\b|\.docker/config|\.config/gcloud|\.bash_history|\.zsh_history"
    r"|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|(?<![\w])\.env(?:\.\w+)?\b|/etc/(?:passwd|shadow)"
    r"|\bkeychain|Login Data|Cookies\.sqlite|\blogins\.json|\bkey4\.db|wallet\.dat"
    r"|\bcredentials\.json|\.kdbx\b|Local State\b|known_hosts)",
    re.IGNORECASE,
)

NETCMD_RE = re.compile(
    r"(?:^|[;&|(`\s])(?:curl|wget|nc|ncat|netcat|socat|telnet|scp|sftp|ftp)(?=\s|$)", re.MULTILINE
)


def script_kind(f: SkillFile) -> str | None:
    """Language of a script file ('python', 'shell', 'js', ...) or None for non-scripts."""
    kind = SCRIPT_SUFFIX.get(f.suffix)
    if kind:
        return kind
    if f.suffix == "" and f.text and f.text.startswith("#!"):
        first = f.text.split("\n", 1)[0].lower()
        for needle, k in (("python", "python"), ("node", "js"), ("sh", "shell"), ("bash", "shell")):
            if needle in first:
                return k
    return None


@dataclass
class CodeUnit:
    """A chunk of code: a whole script file or a fenced block inside a document."""

    file: SkillFile
    kind: str
    text: str
    first_line: int  # file line number of the first line of ``text``
    embedded: bool = False  # True when it came from a fenced block in a document
    lines: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.lines = self.text.splitlines()

    def file_line(self, unit_line: int) -> int:
        return self.first_line + unit_line - 1


_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})\s*([\w+#.-]*)")


def fenced_blocks(text: str) -> list[tuple[str, int, str]]:
    """Return (language, first_content_line, content) for each fenced block."""
    out: list[tuple[str, int, str]] = []
    fence: str | None = None
    lang = ""
    start = 0
    buf: list[str] = []
    for i, line in enumerate(text.splitlines(), start=1):
        m = _FENCE_RE.match(line)
        if fence is None:
            if m:
                fence, lang, start, buf = m.group(1)[0] * 3, m.group(2).lower(), i + 1, []
        elif m and m.group(1).startswith(fence) and not m.group(2):
            out.append((lang, start, "\n".join(buf)))
            fence = None
        else:
            buf.append(line)
    if fence is not None:
        out.append((lang, start, "\n".join(buf)))
    return out


def fenced_line_set(text: str) -> set[int]:
    lines: set[int] = set()
    for _lang, start, content in fenced_blocks(text):
        lines.update(range(start, start + content.count("\n") + 1))
    return lines


def code_units(skill: Skill) -> Iterator[CodeUnit]:
    """Yield every script file and every fenced code block in documents."""
    for f in skill.iter_text():
        kind = script_kind(f)
        if kind:
            yield CodeUnit(f, kind, f.text or "", 1)
        elif f.suffix in (".md", ".markdown", ".txt", ".rst"):
            for lang, start, content in fenced_blocks(f.text or ""):
                if not content.strip():
                    continue
                k = LANG_MAP.get(lang, "shell" if lang in ("", "text", "txt") else "other")
                yield CodeUnit(f, k, content, start, embedded=True)


# --------------------------------------------------------------------------- python AST
def parse_python(text: str) -> ast.AST | None:
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def dotted(node: ast.AST) -> str | None:
    """Dotted name for Name/Attribute chains: ``a.b.c``. None if not a plain chain."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def import_map(tree: ast.AST) -> dict[str, str]:
    """Map local names to fully-qualified names, resolving ``import x as y`` aliases."""
    mapping: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                mapping[(a.asname or a.name).split(".")[0]] = (
                    a.name if a.asname else a.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                mapping[a.asname or a.name] = f"{node.module}.{a.name}"
    return mapping


def resolve(node: ast.AST, imports: dict[str, str]) -> str | None:
    """Resolve a call target to its fully-qualified dotted name where possible."""
    name = dotted(node)
    if not name:
        return None
    head, _, rest = name.partition(".")
    full = imports.get(head, head)
    return f"{full}.{rest}" if rest else full


NET_PREFIXES = (
    "requests.", "httpx.", "aiohttp.", "urllib.request.", "urllib3.", "http.client.",
    "ftplib.", "smtplib.", "telnetlib.", "paramiko.", "websockets.", "websocket.",
    "xmlrpc.client.", "imaplib.", "poplib.", "pycurl.",
)  # fmt: skip
NET_EXACT = {
    "socket.socket", "socket.create_connection", "socket.gethostbyname",
    "socket.gethostbyname_ex", "socket.getaddrinfo", "urllib.urlopen",
}  # fmt: skip
EXEC_CALLS = (
    "os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.Popen",
    "subprocess.check_output", "subprocess.check_call", "subprocess.getoutput",
    "subprocess.getstatusoutput",
)  # fmt: skip


def is_network_call(call: ast.Call, imports: dict[str, str]) -> bool:
    name = resolve(call.func, imports)
    if name:
        if name in NET_EXACT or name.startswith(NET_PREFIXES):
            return True
        if name in EXEC_CALLS:
            for sub in ast.walk(call):
                if (
                    isinstance(sub, ast.Constant)
                    and isinstance(sub.value, str)
                    and NETCMD_RE.search(" " + sub.value)
                ):
                    return True
    return False
