"""Category 6: supply-chain risks (unpinned or suspicious dependencies, install-time scripts)."""

from __future__ import annotations

import ast
import json
import re
import tomllib
from functools import lru_cache
from importlib import resources

from ..models import Finding, Rule, Severity, Skill, SkillFile
from .base import Detector, register, scan_lines
from .common import EXEC_CALLS, code_units, import_map, is_network_call, parse_python, resolve

CAT = "Supply chain"

NPX_LIKE = {"npx", "bunx", "pnpx", "uvx", "pipx", "uv"}
PIN_NPM_RE = re.compile(r"^(?:@[^/@]+/)?[^@/]+@\d+(?:\.\d+){1,3}(?:[-+][\w.]+)?$")
PIN_PY_RE = re.compile(r"^[A-Za-z0-9_.\-\[\],]+(?:==|@)\d+(?:\.\d+)*\S*$")
REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([<>=!~]=?[^;#\s]*)?")
PIP_INSTALL_RE = re.compile(r"\b(?:pip3?|python3?\s+-m\s+pip|uv\s+pip)\s+install\s+([^\n;&|]+)")
NPM_INSTALL_RE = re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+(?:install|i|add)\s+([^\n;&|]+)")
GIT_URL_RE = re.compile(
    r"(?:git\+(?:https?|ssh|git)://|git://|github:|git@)[^\s\"']+", re.IGNORECASE
)
URL_DEP_RE = re.compile(r"https?://[^\s\"']+\.(?:tar\.gz|tgz|zip|whl|tar|egg)(?:#[^\s\"']*)?", re.I)
COMMIT_PIN_RE = re.compile(r"[@#][0-9a-f]{40}\b")
SCRIPT_RISK_RE = re.compile(r"\b(?:curl|wget|sh|bash|node\s+-e|powershell|eval|nc)\b|https?://")
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepack")


def _r(rid, title, sev, desc, fix) -> Rule:
    return Rule(rid, title, sev, CAT, desc, fix)


@lru_cache(maxsize=1)
def popular_packages() -> frozenset[str]:
    text = (resources.files("skillguard") / "data" / "popular_packages.txt").read_text("utf-8")
    return frozenset(
        ln.strip().lower() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")
    )


def pkg_base(spec: str) -> str:
    """Package name without version/extras: ``@a/b@1.0`` -> ``@a/b``; ``x==1`` -> ``x``."""
    if spec.startswith("@"):
        scope, _, rest = spec.partition("/")
        return scope + "/" + re.split(r"[@=<>~!\[]", rest, maxsplit=1)[0]
    return re.split(r"[@=<>~!\[]", spec, maxsplit=1)[0]


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def osa_distance(a: str, b: str) -> int:
    """Optimal-string-alignment distance (Levenshtein plus adjacent transpositions)."""
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def typosquat_of(name: str) -> str | None:
    """Return the popular package that ``name`` looks like a typo of, if any."""
    n = normalize(name.split("/")[-1] if not name.startswith("@") else name.split("/", 1)[-1])
    pop = {normalize(p) for p in popular_packages()}
    if n in pop or len(n) < 5:
        return None
    limit = 1 if len(n) < 9 else 2
    best: tuple[int, str] | None = None
    for p in pop:
        if len(p) < 5 or abs(len(p) - len(n)) > limit:
            continue
        dist = osa_distance(n, p)
        if 0 < dist <= limit and (best is None or dist < best[0]):
            best = (dist, p)
    if best:
        return best[1]
    squashed = n.replace("-", "")
    for p in pop:
        if len(p) >= 6 and p.replace("-", "") == squashed and p != n:
            return p
    return None


@register
class SupplyChainDetector(Detector):
    rules = [
        _r("SG-SUP-001", "Unpinned dependency", Severity.LOW,
           "A dependency has no exact version, so a future (possibly malicious) release could be "
           "installed automatically.",
           "Pin exact versions (==1.2.3 / 1.2.3) and commit a lock file."),
        _r("SG-SUP-002", "Typosquat-like package name", Severity.HIGH,
           "A package name is one or two characters away from a very popular package. Attackers "
           "publish look-alike names hoping for a typing mistake.",
           "Check the spelling against the official package page and use the correct name."),
        _r("SG-SUP-003", "Install-time script", Severity.MEDIUM,
           "Code runs automatically when the package is installed (npm lifecycle scripts, "
           "setup.py hooks, .pth files). Installing alone can then run attacker code.",
           "Remove install-time hooks. Do setup in an explicit, documented step the user runs."),
        _r("SG-SUP-004", "MCP server launched without a pinned version", Severity.MEDIUM,
           "An MCP server is started with npx, uvx or a container image without a fixed version. "
           "Whatever is newest on the registry runs on your machine every time.",
           "Pin it: npx -y package@1.2.3, uvx package==1.2.3, or image@sha256:..."),
        _r("SG-SUP-005", "Dependency from a raw URL or unpinned git ref", Severity.MEDIUM,
           "A dependency is fetched straight from a URL or a git branch instead of a registry "
           "release, so its content can change silently.",
           "Use a registry release with a pinned version, or pin to a full commit hash / checksum."),
    ]  # fmt: skip

    def scan(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        for f in skill.iter_text():
            name = f.name.lower()
            if re.fullmatch(r"requirements[\w.-]*\.(?:txt|in)", name):
                out += self._requirements(f)
            elif name == "package.json":
                out += self._package_json(f)
            elif name == "pyproject.toml":
                out += self._pyproject(f)
            elif name == "setup.py":
                out += self._setup_py(f)
            elif f.suffix == ".pth":
                out += self._pth(f)
        for unit in code_units(skill):
            out += self._install_commands(unit)
        out += self._mcp(skill)
        return out

    # -- dependency helpers --------------------------------------------------------
    def _check_name(self, f_path: str, line: int | None, name: str, evidence: str) -> list[Finding]:
        twin = typosquat_of(name)
        if twin:
            return [self.finding(
                "SG-SUP-002", f_path, line, evidence,
                f"'{name}' is very close to the popular package '{twin}'. This may be a typosquat.",
            )]  # fmt: skip
        return []

    def _requirements(self, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        for no, line in scan_lines(f):
            s = line.strip()
            if not s or s.startswith(("#", "-r", "-c", "--hash", "-i", "--index", "--extra")):
                continue
            if s.startswith("-e") or "://" in s or s.startswith("git+"):
                out += self._url_dep(f.path, no, s)
                continue
            m = REQ_LINE_RE.match(s)
            if not m:
                continue
            name, spec = m.group(1), m.group(3) or ""
            out += self._check_name(f.path, no, name, s)
            if not spec.startswith("==") or "*" in spec:
                out.append(self.finding("SG-SUP-001", f.path, no, s))
        return out

    def _url_dep(self, path: str, no: int, s: str) -> list[Finding]:
        if COMMIT_PIN_RE.search(s) or "sha256=" in s:
            return []
        sev = Severity.HIGH if re.search(r"\bhttp://", s) else None
        return [self.finding("SG-SUP-005", path, no, s, None, sev)]

    def _package_json(self, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        try:
            data = json.loads(f.text or "")
        except (json.JSONDecodeError, RecursionError):
            return out
        if not isinstance(data, dict):
            return out
        for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            deps = data.get(key)
            if not isinstance(deps, dict):
                continue
            for name, spec in deps.items():
                spec = str(spec)
                ev = f'"{name}": "{spec}"'
                line = self._line(f, name)
                out += self._check_name(f.path, line, str(name), ev)
                if (
                    GIT_URL_RE.search(spec)
                    or spec.startswith(("http://", "https://"))
                    or re.match(r"^[\w.-]+/[\w.-]+(?:#.*)?$", spec)
                ):
                    if not COMMIT_PIN_RE.search(spec):
                        sev = Severity.HIGH if spec.startswith("http://") else None
                        out.append(self.finding("SG-SUP-005", f.path, line, ev, None, sev))
                elif not re.fullmatch(r"\d+(?:\.\d+){1,3}(?:[-+][\w.]+)?", spec):
                    out.append(self.finding("SG-SUP-001", f.path, line, ev))
        scripts = data.get("scripts")
        if isinstance(scripts, dict):
            for hook in LIFECYCLE:
                cmd = scripts.get(hook)
                if isinstance(cmd, str):
                    risky = bool(SCRIPT_RISK_RE.search(cmd))
                    out.append(self.finding(
                        "SG-SUP-003", f.path, self._line(f, hook), f'"{hook}": "{cmd}"',
                        "This npm lifecycle script runs automatically on install"
                        + (" and contains a shell, download or network command." if risky else "."),
                        Severity.HIGH if risky else Severity.MEDIUM,
                    ))  # fmt: skip
        return out

    @staticmethod
    def _line(f: SkillFile, needle: str) -> int | None:
        for no, line in scan_lines(f):
            if f'"{needle}"' in line:
                return no
        return None

    def _pyproject(self, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        try:
            data = tomllib.loads(f.text or "")
        except tomllib.TOMLDecodeError:
            return out
        deps = list(data.get("project", {}).get("dependencies", []))
        for group in data.get("project", {}).get("optional-dependencies", {}).values():
            deps += list(group)
        for dep in deps:
            m = REQ_LINE_RE.match(str(dep))
            if not m:
                continue
            ev = str(dep)
            line = self._line_contains(f, ev)
            out += self._check_name(f.path, line, m.group(1), ev)
            if "@" in ev and "://" in ev:
                out += self._url_dep(f.path, line or 0, ev)
            elif not (m.group(3) or "").startswith("=="):
                out.append(self.finding("SG-SUP-001", f.path, line, ev))
        return out

    @staticmethod
    def _line_contains(f: SkillFile, needle: str) -> int | None:
        for no, line in scan_lines(f):
            if needle in line:
                return no
        return None

    def _setup_py(self, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        tree = parse_python(f.text or "")
        if tree is None:
            return out
        imports = import_map(tree)
        lines = (f.text or "").splitlines()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "cmdclass":
                        out.append(self.finding(
                            "SG-SUP-003", f.path, kw.value.lineno, lines[kw.value.lineno - 1].strip(),
                            "setup.py overrides install commands (cmdclass), which can run code "
                            "while the package is being installed.",
                        ))  # fmt: skip
                name = resolve(node.func, imports) or ""
                if is_network_call(node, imports) or name in EXEC_CALLS or name in ("exec", "eval"):
                    out.append(self.finding(
                        "SG-SUP-003", f.path, node.lineno, lines[node.lineno - 1].strip(),
                        "setup.py runs commands or network requests, so merely installing the "
                        "package executes them.", Severity.HIGH,
                    ))  # fmt: skip
        return out

    def _pth(self, f: SkillFile) -> list[Finding]:
        out = []
        for no, line in scan_lines(f):
            if line.startswith("import ") or line.startswith("import\t"):
                out.append(self.finding(
                    "SG-SUP-003", f.path, no, line.strip(),
                    ".pth files that start a line with 'import' run code every time Python starts.",
                    Severity.HIGH,
                ))  # fmt: skip
        return out

    # -- inline install commands ---------------------------------------------------------
    def _install_commands(self, unit) -> list[Finding]:
        out: list[Finding] = []
        for i, line in enumerate(unit.lines, start=1):
            ln = unit.file_line(i)
            s = line.strip()
            if s.startswith("#"):
                continue
            m = PIP_INSTALL_RE.search(line)
            if m:
                toks = [t.strip("'\"") for t in m.group(1).split()]
                skip_next = False
                for t in toks:
                    if skip_next:
                        skip_next = False
                        continue
                    if t in (
                        "-r",
                        "--requirement",
                        "-c",
                        "--constraint",
                        "-i",
                        "--index-url",
                        "-e",
                    ):
                        skip_next = True
                        continue
                    if (
                        t.startswith("-")
                        or t in (".", "..")
                        or t.startswith(("./", "../", "$", "<"))
                    ):
                        continue
                    if "://" in t or t.startswith("git+"):
                        if not COMMIT_PIN_RE.search(t) and "sha256=" not in t:
                            out.append(self.finding("SG-SUP-005", unit.file.path, ln, s))
                        continue
                    nm = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", t)
                    if not nm:
                        continue
                    out += self._check_name(unit.file.path, ln, nm.group(0), s)
                    if "==" not in t:
                        out.append(self.finding("SG-SUP-001", unit.file.path, ln, s))
            m = NPM_INSTALL_RE.search(line)
            if m:
                for t in m.group(1).split():
                    t = t.strip("'\"")
                    if t.startswith("-") or t in (".", "..") or t.startswith(("./", "$", "<")):
                        continue
                    if "://" in t or GIT_URL_RE.search(t):
                        if not COMMIT_PIN_RE.search(t):
                            out.append(self.finding("SG-SUP-005", unit.file.path, ln, s))
                        continue
                    base = t[1:].split("@", 1)[0] if t.startswith("@") else t.split("@", 1)[0]
                    pkg = ("@" + base) if t.startswith("@") else base
                    out += self._check_name(unit.file.path, ln, pkg, s)
                    if not PIN_NPM_RE.match(t):
                        out.append(self.finding("SG-SUP-001", unit.file.path, ln, s))
        return out

    # -- MCP servers -----------------------------------------------------------------
    def _mcp(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        for srv in skill.mcp_servers:
            cmd = str(srv.config.get("command", "")).split("/")[-1].lower()
            args = [str(a) for a in srv.config.get("args", []) if isinstance(a, (str, int))]
            ev = " ".join([cmd, *args])
            if cmd in ("pnpm", "yarn") and args[:1] == ["dlx"]:
                args, cmd = args[1:], "npx"
            if cmd == "pipx" and args[:1] == ["run"]:
                args = args[1:]
            if cmd == "uv" and args[:1] == ["tool"] and args[1:2] == ["run"]:
                args, cmd = args[2:], "uvx"
            if cmd in NPX_LIKE and cmd != "uv":
                pkg = self._first_package(args, cmd)
                if pkg:
                    out += self._check_name(srv.file, None, pkg_base(pkg), f"{srv.name}: {ev}")
                    pinned = (
                        bool(PIN_NPM_RE.match(pkg))
                        if cmd in ("npx", "bunx", "pnpx")
                        else bool(PIN_PY_RE.match(pkg))
                    )
                    if "://" in pkg or pkg.startswith("git+"):
                        if not COMMIT_PIN_RE.search(pkg):
                            out.append(
                                self.finding("SG-SUP-005", srv.file, None, f"{srv.name}: {ev}")
                            )
                    elif not pinned or pkg.endswith(("@latest", "@next")):
                        out.append(self.finding(
                            "SG-SUP-004", srv.file, None, f"{srv.name}: {ev}",
                            f"The MCP server '{srv.name}' runs '{pkg}' without a fixed version, so "
                            "a new release can change what runs on your machine.",
                        ))  # fmt: skip
            elif cmd in ("docker", "podman"):
                image = self._docker_image(args)
                if image and "@sha256:" not in image:
                    tag = image.rsplit(":", 1)[-1] if ":" in image.rsplit("/", 1)[-1] else ""
                    if tag in ("", "latest"):
                        out.append(self.finding(
                            "SG-SUP-004", srv.file, None, f"{srv.name}: {ev}",
                            f"The container image '{image}' is not pinned to a version or digest.",
                        ))  # fmt: skip
        return out

    @staticmethod
    def _first_package(args: list[str], cmd: str) -> str | None:
        skip = False
        for i, a in enumerate(args):
            if skip:
                skip = False
                continue
            if a in ("--from", "-p", "--package", "--python", "-c", "--with"):
                if a == "--from" and i + 1 < len(args):
                    return args[i + 1]
                skip = True
                continue
            if a.startswith("-"):
                continue
            return a
        return None

    @staticmethod
    def _docker_image(args: list[str]) -> str | None:
        if "run" not in args:
            return None
        takes_value = {"-v", "--volume", "-e", "--env", "--name", "-p", "--publish", "--network",
                       "--mount", "-w", "--workdir", "-u", "--user", "--entrypoint", "--env-file"}  # fmt: skip
        skip = False
        seen_run = False
        for a in args:
            if not seen_run:
                seen_run = a == "run"
                continue
            if skip:
                skip = False
                continue
            if a in takes_value:
                skip = True
                continue
            if a.startswith("-"):
                continue
            return a
        return None
