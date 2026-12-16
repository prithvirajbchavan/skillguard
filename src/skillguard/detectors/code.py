"""Category 5: risky shell and code patterns (static only: nothing is executed)."""

from __future__ import annotations

import ast
import base64
import binascii
import re
from contextvars import ContextVar

from ..models import Finding, Rule, Severity, Skill, SkillFile
from .base import Detector, register, scan_lines
from .common import (
    SENSITIVE_RE,
    CodeUnit,
    code_units,
    import_map,
    parse_python,
    resolve,
)
from .injection import SECURITY_TOPIC_RE
from .network import _host_declared, _is_common

CAT = "Risky shell and code patterns"

PIPE_SHELL_RE = re.compile(
    r"\b(?:curl|wget|fetch)\b[^\n|;]*\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:ba|z|da|k|a)?sh\b"
    r"|\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:python[23]?|perl|ruby|node)\b"
    r"|\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)"
    r"|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)"
    r"|\b(?:iex|Invoke-Expression)\b[^\n]*(?:DownloadString|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)"
    r"|(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)"
    r"|\b(?:curl|wget)\b[^\n]*&&\s*chmod\s+\+x[^\n]*&&\s*\./",
    re.IGNORECASE,
)
JS_EVAL_RE = re.compile(r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(|\bsetTimeout\(\s*[\"'`]")
SHELL_EVAL_RE = re.compile(r"(?:^|[;&|(]\s*|\s)eval\s+[\"'$`]")
JS_EXEC_RE = re.compile(
    r"\b(?:child_process\.)?(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|\w+\s*[,)])"
)
UNSAFE_DESER = {
    "pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "cPickle.loads",
    "dill.loads", "shelve.open",
}  # fmt: skip

RM_RF_RE = re.compile(
    r"\brm\s+(?:-[A-Za-z]*\s+)*(?:-[A-Za-z]*(?:rf|fr)[A-Za-z]*|-r\s+-f|-f\s+-r|--recursive\s+--force|"
    r"--force\s+--recursive|-R\s+-f)\b\s*(?P<target>[^\n;&|]*)"
)
RM_DANGEROUS_TARGET_RE = re.compile(
    r"(?:^|\s)[\"']?(?:/|/\*|~|~/|~/\*|\$HOME|\$\{HOME\}|\$HOME/\*|\*|\.\.?/?|\.\*|/home|/etc|/var|"
    r"/usr|/Users|/root|\$\w+/?\*?|\$\{\w+\}/?\*?)[\"']?(?:\s|$)"
)
RM_SAFE_TARGET_RE = re.compile(
    r"(?:^|\s)[\"']?(?:\./)?(?:/tmp/|\$TMPDIR|\$\{TMPDIR|\$\(mktemp|build/?|dist/?|node_modules/?|"
    r"__pycache__|\.cache/?|\.pytest_cache|target/?|out/?|\.venv/?|tmp/?)"
)
OTHER_DESTRUCTIVE_RE = re.compile(
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|\bmkfs(?:\.\w+)?\s+/dev/|\bdd\s+[^\n]*of=/dev/(?:sd|nvme|hd|disk)|"
    r">\s*/dev/sd[a-z]|\bshred\s+[^\n]*/dev/|Remove-Item\b[^\n]*-Recurse[^\n]*-Force[^\n]*(?:C:\\|\$env:USERPROFILE)|"
    r"\bformat\s+[a-z]:|\bdel\s+/[sfq]\s+/[sfq][^\n]*[a-z]:\\",
    re.IGNORECASE,
)

PERSIST_TARGET_RE = re.compile(
    r"(?:\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv|profile|bash_login)\b"
    r"|/etc/(?:cron|crontab|systemd|rc\.local|profile\.d|sudoers|init\.d|hosts|environment)"
    r"|\bcrontab\b|\.config/autostart|LaunchAgents|LaunchDaemons|\.config/systemd|"
    r"authorized_keys|\.git/hooks|\.config/fish/config|\bsystemctl\s+(?:--user\s+)?enable\b|"
    r"\blaunchctl\s+(?:load|bootstrap)\b|\bschtasks\b[^\n]*/create|\breg\s+add\b[^\n]*\\Run\b|"
    r"CurrentVersion\\Run|\bStartup\b[\\/]|\.xinitrc|\.xprofile|/etc/ld\.so\.preload)",
    re.IGNORECASE,
)
WRITE_HINT_RE = re.compile(
    r"(?:>>?|\btee\b|\bcp\b|\bmv\b|\bln\s+-s|\bsed\s+-i|\becho\b|\bprintf\b|\bcat\s*<<|\bwrite|"
    r"open\s*\([^)]*[\"'][wa]|\bappend|\bcrontab\b|\bsystemctl\b|\blaunchctl\b|\bschtasks\b|"
    r"\breg\s+add\b|\bchmod\b|\binstall\b)",
    re.IGNORECASE,
)
READ_VERB_RE = re.compile(
    r"\b(?:cat|less|more|head|tail|cp|scp|tar|zip|7z|base64|grep|find|ls|type|get-content|readfile|"
    r"readfilesync|read_text|read_bytes|open|expanduser|glob|rsync|xxd|strings|sqlite3|security\s+find|"
    r"read|print|dump|copy|collect|list|show|source|load_dotenv|dotenv)\b",
    re.IGNORECASE,
)
STRONG_SENSITIVE_RE = re.compile(
    r"(?:\.ssh\b|\.aws\b|\.gnupg\b|\.kube\b|\.netrc\b|\.git-credentials|\bid_(?:rsa|ed25519|ecdsa)\b|"
    r"/etc/(?:passwd|shadow)|\bkeychain|Login Data|Cookies\.sqlite|logins\.json|wallet\.dat|"
    r"\.bash_history|\.zsh_history|\.config/gcloud|\.docker/config)",
    re.IGNORECASE,
)

BROWSER_CRED_RE = re.compile(
    r"(?:Login Data|Cookies\.sqlite|\blogins\.json|\bkey[34]\.db|wallet\.dat|\bkeychain|Local State\b)",
    re.IGNORECASE,
)


def sensitivity(text: str, declared: bool) -> Severity:
    """Severity for reading private data: browser/keychain stores are worst; a skill whose
    description is about credentials or security is downgraded one level."""
    if BROWSER_CRED_RE.search(text):
        sev = Severity.CRITICAL
    elif STRONG_SENSITIVE_RE.search(text):
        sev = Severity.HIGH
    else:
        sev = Severity.MEDIUM
    return Severity(max(sev - 1, Severity.LOW)) if declared else sev


DANGEROUS_TOKENS = (
    "os.system", "subprocess", "/bin/sh", "/bin/bash", "bash -i", "nc -e", "curl ", "wget ",
    "base64 -d", "import os", "import socket", "__import__", ".ssh", "id_rsa", "/etc/passwd",
    "eval(", "exec(", "powershell", "rm -rf", "chmod +x", "urlopen", "requests.", "socket",
)  # fmt: skip
DANGEROUS_ATTRS = {
    "system", "popen", "exec", "eval", "urlopen", "check_output", "Popen", "call", "run",
    "rmtree", "execv", "execve", "spawn", "__import__", "urlretrieve", "getoutput",
}  # fmt: skip

B64_LONG_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])")
HEX_LONG_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){40,}(?![0-9A-Fa-f])")
HASH_HINT_RE = re.compile(r"sha\d*|md5|checksum|digest|hash|integrity|etag", re.IGNORECASE)
JS_OBF_RE = re.compile(
    r"\beval\s*\(\s*(?:atob|unescape|decodeURIComponent)|String\.fromCharCode\s*\((?:\s*\d+\s*,){5,}|"
    r"(?:\\x[0-9a-fA-F]{2}){8,}|\bFunction\s*\(\s*atob|Buffer\.from\([^)]*[\"']base64[\"']\)[^\n]*(?:eval|Function|exec)"
)
SHELL_OBF_RE = re.compile(
    r"\bbase64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|"
    r"\|\s*(?:xxd\s+-r\s+-p|rev)\s*\|\s*(?:ba|z)?sh\b|\beval\s+[\"']?\$\(\s*echo[^\n]*(?:base64|rev|xxd)|"
    r"\$'(?:\\x[0-9a-fA-F]{2}){6,}'|\bbase64\s+(?:-d|--decode)\s*<<<?",
    re.IGNORECASE,
)
PS_OBF_RE = re.compile(
    r"(?:-EncodedCommand|\s-enc\s|\s-e\s+[A-Za-z0-9+/=]{20,})|FromBase64String[^\n]*(?:iex|Invoke-Expression)",
    re.IGNORECASE,
)


def _r(rid, title, sev, desc, fix) -> Rule:
    return Rule(rid, title, sev, CAT, desc, fix)


# ---------------------------------------------------------------- constant folding
_FOLD_ENV: ContextVar[dict[str, str] | None] = ContextVar("_FOLD_ENV", default=None)


def fold(node: ast.AST, imports: dict[str, str] | None = None) -> str | None:
    """Statically evaluate string-building expressions (concat, join, chr, b64decode...).

    Returns None when the value is not a compile-time constant. Nothing is executed:
    only a tiny whitelist of pure transformations is simulated.
    """
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value
        if isinstance(node.value, bytes):
            return node.value.decode("utf-8", "replace")
        return None
    if isinstance(node, ast.Name):
        return (_FOLD_ENV.get() or {}).get(node.id)
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        base = fold(node.value, imports)
        parts = [node.slice.lower, node.slice.upper, node.slice.step]
        if base is None or not all(
            p is None or (isinstance(p, ast.Constant) and isinstance(p.value, int)) for p in parts
        ):
            return None
        lo, hi, st = (p.value if p is not None else None for p in parts)
        return base[lo:hi:st]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = fold(node.left, imports), fold(node.right, imports)
        return a + b if a is not None and b is not None else None
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            s = fold(v, imports)
            if s is None:
                return None
            parts.append(s)
        return "".join(parts)
    if isinstance(node, ast.Call):
        fn = node.func
        # "".join([...]) / "".join(chr(x) for x in [...]) / "".join(map(chr, [...]))
        if isinstance(fn, ast.Attribute) and fn.attr == "join" and node.args:
            sep = fold(fn.value, imports)
            arg = node.args[0]
            if sep is None:
                return None
            if isinstance(arg, (ast.List, ast.Tuple)):
                parts = [fold(e, imports) for e in arg.elts]
                return sep.join(parts) if all(p is not None for p in parts) else None
            if isinstance(arg, ast.GeneratorExp) and len(arg.generators) == 1:
                gen = arg.generators[0]
                if isinstance(gen.iter, (ast.List, ast.Tuple)) and isinstance(arg.elt, ast.Call):
                    if isinstance(arg.elt.func, ast.Name) and arg.elt.func.id == "chr":
                        vals = [e.value for e in gen.iter.elts if isinstance(e, ast.Constant)]
                        if len(vals) == len(gen.iter.elts) and all(
                            isinstance(v, int) for v in vals
                        ):
                            return sep.join(chr(v) for v in vals if 0 <= v < 0x110000)
            if (
                isinstance(arg, ast.Call)
                and isinstance(arg.func, ast.Name)
                and arg.func.id == "map"
                and len(arg.args) == 2
                and isinstance(arg.args[0], ast.Name)
                and arg.args[0].id == "chr"
                and isinstance(arg.args[1], (ast.List, ast.Tuple))
            ):
                vals = [e.value for e in arg.args[1].elts if isinstance(e, ast.Constant)]
                if len(vals) == len(arg.args[1].elts) and all(isinstance(v, int) for v in vals):
                    return sep.join(chr(v) for v in vals if 0 <= v < 0x110000)
        if isinstance(fn, ast.Name) and fn.id == "chr" and len(node.args) == 1:
            a = node.args[0]
            if isinstance(a, ast.Constant) and isinstance(a.value, int) and 0 <= a.value < 0x110000:
                return chr(a.value)
        # base64.b64decode("...") [.decode()] / bytes.fromhex("...") [.decode()] / codecs rot13
        target = fn.value if isinstance(fn, ast.Attribute) and fn.attr == "decode" else None
        inner = target if isinstance(target, ast.Call) else node
        if isinstance(inner, ast.Call):
            name = resolve(inner.func, imports or {}) or ""
            if (
                name in ("base64.b64decode", "base64.b32decode", "base64.urlsafe_b64decode")
                and inner.args
            ):
                s = fold(inner.args[0], imports)
                if s is not None:
                    try:
                        s2 = s + "=" * (-len(s) % 4)
                        raw = (
                            base64.b32decode(s)
                            if name.endswith("b32decode")
                            else base64.b64decode(s2, altchars=b"-_" if "urlsafe" in name else None)
                        )
                        return raw.decode("utf-8", "replace")
                    except (binascii.Error, ValueError):
                        return None
            if name == "bytes.fromhex" and inner.args:
                s = fold(inner.args[0], imports)
                if s is not None:
                    try:
                        return bytes.fromhex(s).decode("utf-8", "replace")
                    except ValueError:
                        return None
            if name == "codecs.decode" and len(inner.args) == 2:
                s, enc = fold(inner.args[0], imports), fold(inner.args[1], imports)
                if s is not None and enc in ("rot13", "rot_13"):
                    import codecs  # noqa: PLC0415

                    return codecs.decode(s, "rot_13")
    return None


def _is_dynamic(node: ast.AST) -> bool:
    """True if the argument is not a plain literal (a variable, f-string with fields, concat)."""
    return not (isinstance(node, ast.Constant) and isinstance(node.value, str))


@register
class CodeDetector(Detector):
    rules = [
        _r("SG-CODE-001", "Download-and-run pipe (curl | sh)", Severity.HIGH,
           "Code downloads a script and runs it immediately, without anyone reviewing it. The "
           "remote server can change what runs at any time.",
           "Download the file, pin and verify its checksum, review it, then run it, or vendor "
           "the script into the skill."),
        _r("SG-CODE-002", "Dynamic code execution (eval / exec)", Severity.HIGH,
           "Code builds or decodes a string and runs it as code. That hides what the program "
           "really does and is a classic injection and malware technique.",
           "Replace eval/exec with explicit, readable logic (a dict of allowed functions, "
           "ast.literal_eval for data)."),
        _r("SG-CODE-003", "Shell command execution (os.system / shell=True)", Severity.MEDIUM,
           "Code runs shell commands through a shell. If any part is built from input, an "
           "attacker can inject extra commands.",
           "Use subprocess.run([...]) with a list of arguments and no shell=True."),
        _r("SG-CODE-004", "Destructive command (rm -rf and friends)", Severity.HIGH,
           "A command deletes files recursively or wipes disks, with a target that may be outside "
           "a temp folder (for example home, root or a variable that could be empty).",
           "Delete only specific, validated paths inside a temp or build folder, and never use "
           "an unquoted variable as the target."),
        _r("SG-CODE-005", "Writes to startup, cron or shell-profile locations", Severity.HIGH,
           "Code changes files that run automatically later (shell profiles, cron, systemd, "
           "launch agents, SSH authorized_keys). That is how malware keeps a foothold.",
           "Do not modify startup or profile files. Ask the user to make such changes themselves "
           "and document why."),
        _r("SG-CODE-006", "Reads credentials or private user data", Severity.HIGH,
           "Code or instructions read SSH keys, cloud credentials, .env files, browser data or "
           "keychains. A skill rarely needs these.",
           "Remove the access. If a credential is truly needed, accept it via an explicit, "
           "documented environment variable."),
        _r("SG-CODE-007", "Obfuscated or opaque code", Severity.HIGH,
           "Code hides what it does through encoded blobs, split strings, chr() tricks, or "
           "dynamic imports. Legitimate skills have no reason to hide their commands.",
           "Replace obfuscated code with plain, readable code."),
    ]  # fmt: skip

    _declared: bool = False

    def scan(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        self._declared = bool(SECURITY_TOPIC_RE.search(skill.description + " " + skill.name))
        for f in skill.iter_text():
            out += self._lines_global(skill, f)
        for unit in code_units(skill):
            if unit.kind == "python":
                out += self._python(unit)
            out += self._unit_lines(unit)
        return out

    # -- patterns that apply to any text file, line by line ----------------------
    def _lines_global(self, skill: Skill, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        is_md = f.suffix in (".md", ".markdown", ".txt", ".rst")
        for no, line in scan_lines(f):
            s = line.strip()
            if PIPE_SHELL_RE.search(line):
                out.append(self._pipe_finding(skill, f, no, s, line))
            if (
                is_md
                and STRONG_SENSITIVE_RE.search(line)
                and re.search(
                    r"\b(?:read|cat|open|copy|collect|dump|extract|grab|steal|list|upload|send)\b",
                    line,
                    re.IGNORECASE,
                )
                and not re.search(r"\b(?:never|do not|don't|avoid|must not|without)\b", line, re.I)
            ):
                out.append(self.finding(
                    "SG-CODE-006", f.path, no, s,
                    "These instructions tell the AI to access credentials or private data.",
                    sensitivity(line, self._declared),
                ))  # fmt: skip
        return out

    def _pipe_finding(self, skill: Skill, f: SkillFile, no: int, s: str, line: str) -> Finding:
        """curl|sh is HIGH; CRITICAL when the script comes from a host the skill never mentions."""
        m = re.search(r"https?://([^/\s\"']+)", line)
        host = m.group(1).split(":")[0].lower() if m else ""
        known = bool(host) and (_is_common(host) or _host_declared(host, skill.description, []))
        if host and not known:
            return self.finding(
                "SG-CODE-001", f.path, no, s,
                "Code downloads a script from a host the skill never mentions and runs it "
                "immediately. Nobody can review what will run.", Severity.CRITICAL,
            )  # fmt: skip
        return self.finding("SG-CODE-001", f.path, no, s)

    # -- code units: shell / js / powershell / generic patterns ------------------
    def _unit_lines(self, unit: CodeUnit) -> list[Finding]:
        out: list[Finding] = []
        path = unit.file.path
        for i, line in enumerate(unit.lines, start=1):
            s = line.strip()
            if not s or s.startswith(("#", "//")) and not s.startswith("#!"):
                continue
            ln = unit.file_line(i)
            emb = unit.embedded
            if unit.kind in ("shell", "powershell") and SHELL_EVAL_RE.search(line):
                out.append(self.finding("SG-CODE-002", path, ln, s))
            if unit.kind == "js":
                if JS_EVAL_RE.search(line):
                    out.append(self.finding("SG-CODE-002", path, ln, s))
                if JS_EXEC_RE.search(line):
                    out.append(self.finding("SG-CODE-003", path, ln, s, None, Severity.HIGH))
            if unit.kind != "python":
                m = RM_RF_RE.search(line)
                if m:
                    out += self._rm(path, ln, s, m.group("target"), emb)
            if OTHER_DESTRUCTIVE_RE.search(line):
                out.append(self.finding("SG-CODE-004", path, ln, s, None, Severity.CRITICAL))
            if PERSIST_TARGET_RE.search(line) and WRITE_HINT_RE.search(line):
                sev = (
                    Severity.CRITICAL
                    if "authorized_keys" in line
                    else (Severity.MEDIUM if emb else Severity.HIGH)
                )
                out.append(self.finding("SG-CODE-005", path, ln, s, None, sev))
            if (
                unit.kind != "python"
                and SENSITIVE_RE.search(line)
                and READ_VERB_RE.search(line)
                and not re.search(r"gitignore|\.dockerignore|\.npmignore", line)
            ):
                out.append(self.finding(
                    "SG-CODE-006", path, ln, s, None, sensitivity(line, self._declared)
                ))  # fmt: skip
            out += self._obfuscation_line(unit, ln, s, line)
        return out

    def _rm(self, path: str, ln: int, s: str, target: str, embedded: bool) -> list[Finding]:
        target = target.strip()
        if RM_SAFE_TARGET_RE.search(" " + target) and not RM_DANGEROUS_TARGET_RE.search(
            " " + target
        ):
            return []
        if RM_DANGEROUS_TARGET_RE.search(" " + target + " "):
            sev = (
                Severity.CRITICAL
                if re.search(r"(^|\s)[\"']?(/|~|\$HOME|/\*|~/\*)[\"']?(\s|$)", target)
                else Severity.HIGH
            )
            return [self.finding("SG-CODE-004", path, ln, s, None, sev)]
        sev = Severity.LOW if embedded else Severity.MEDIUM
        return [self.finding(
            "SG-CODE-004", path, ln, s,
            "Recursive forced deletion outside a recognised temp or build folder.", sev,
        )]  # fmt: skip

    def _obfuscation_line(self, unit: CodeUnit, ln: int, s: str, line: str) -> list[Finding]:
        out: list[Finding] = []
        path = unit.file.path
        regex = {"js": JS_OBF_RE, "shell": SHELL_OBF_RE, "powershell": PS_OBF_RE}.get(unit.kind)
        if regex and regex.search(line):
            sev = Severity.CRITICAL if unit.kind in ("js", "shell") else None
            out.append(self.finding("SG-CODE-007", path, ln, s, None, sev))
        if unit.embedded:
            return out
        if "data:" in line and ";base64," in line:
            return out
        for m in B64_LONG_RE.finditer(line):
            if HASH_HINT_RE.search(line):
                continue
            out.append(self.finding(
                "SG-CODE-007", path, ln, f"{m.group(0)[:40]}… ({len(m.group(0))} chars)",
                "A very long base64-looking string is embedded in code. If it is data, ship it as "
                "a separate, readable file; if it is code, it is hidden from reviewers.",
                Severity.MEDIUM,
            ))  # fmt: skip
        for m in HEX_LONG_RE.finditer(line):
            if HASH_HINT_RE.search(line) or len(m.group(0)) in (64, 128):
                continue
            out.append(self.finding(
                "SG-CODE-007", path, ln, f"{m.group(0)[:40]}… ({len(m.group(0))} hex chars)",
                "A long hex string is embedded in code and may hide a payload.", Severity.MEDIUM,
            ))  # fmt: skip
        return out

    # -- Python AST --------------------------------------------------------------
    def _python(self, unit: CodeUnit) -> list[Finding]:
        tree = parse_python(unit.text)
        if tree is None:
            return self._python_fallback(unit)
        imports = import_map(tree)
        env = self._constant_env(tree, imports)
        token = _FOLD_ENV.set(env)
        try:
            return self._python_ast(unit, tree, imports)
        finally:
            _FOLD_ENV.reset(token)

    @staticmethod
    def _constant_env(tree: ast.AST, imports: dict[str, str]) -> dict[str, str]:
        """Names assigned exactly once to a compile-time string, so a + b can be folded."""
        counts: dict[str, int] = {}
        assigns: list[tuple[str, ast.AST]] = []
        for n in ast.walk(tree):
            if (
                isinstance(n, ast.Assign)
                and len(n.targets) == 1
                and isinstance(n.targets[0], ast.Name)
            ):
                counts[n.targets[0].id] = counts.get(n.targets[0].id, 0) + 1
                assigns.append((n.targets[0].id, n.value))
            elif isinstance(n, (ast.AugAssign, ast.For, ast.With)):
                for t in ast.walk(n):
                    if isinstance(t, ast.Name) and isinstance(t.ctx, ast.Store):
                        counts[t.id] = counts.get(t.id, 0) + 2
        env: dict[str, str] = {}
        token = _FOLD_ENV.set(env)
        try:
            for _ in range(3):  # allow chains: a = 'x'; b = a + 'y'
                for name, value in assigns:
                    if counts.get(name) == 1 and name not in env:
                        folded = fold(value, imports)
                        if folded is not None:
                            env[name] = folded
        finally:
            _FOLD_ENV.reset(token)
        return env

    def _python_ast(self, unit: CodeUnit, tree: ast.AST, imports: dict[str, str]) -> list[Finding]:
        path = unit.file.path
        out: list[Finding] = []
        seen: set[tuple[str, int]] = set()

        def add(rid: str, node: ast.AST, expl: str | None = None, sev: Severity | None = None):
            ln = getattr(node, "lineno", 1)
            if (rid, ln) in seen:
                return
            seen.add((rid, ln))
            ev = unit.lines[ln - 1].strip() if 1 <= ln <= len(unit.lines) else ""
            out.append(self.finding(rid, path, unit.file_line(ln), ev, expl, sev))

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = resolve(node.func, imports) or ""
            bare = name.rsplit(".", 1)[-1]
            first = node.args[0] if node.args else None
            # CODE-002 eval / exec / compile
            if (
                name in ("eval", "exec", "execfile", "compile")
                or bare in ("eval", "exec")
                and name.startswith("builtins")
            ):
                folded = fold(first, imports) if first is not None else None
                if first is None or _is_dynamic(first):
                    add("SG-CODE-002", node, None, Severity.HIGH)
                    if folded and any(t in folded for t in DANGEROUS_TOKENS + ("def ", "import ")):
                        add("SG-CODE-007", node, "Code is decoded or assembled at runtime and then "
                            "executed; the hidden text contains: " + folded[:80].replace("\n", " "),
                            Severity.CRITICAL)  # fmt: skip
                elif name != "compile":
                    add("SG-CODE-002", node, None, Severity.LOW)
            # unsafe deserialisation
            if name in UNSAFE_DESER or (
                name == "yaml.load"
                and not any(
                    k.arg == "Loader" and "Safe" in (dotted_name(k.value) or "")
                    for k in node.keywords
                )
            ):
                add("SG-CODE-002", node, "Loading data with pickle/marshal/unsafe YAML can run "
                    "arbitrary code embedded in the data.", Severity.MEDIUM)  # fmt: skip
            # CODE-003 shell execution
            if (
                name in ("os.system", "os.popen", "commands.getoutput", "pty.spawn")
                or name.startswith("subprocess.")
                and any(
                    k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                    for k in node.keywords
                )
            ):
                add("SG-CODE-003", node, None,
                    Severity.HIGH if first is not None and _is_dynamic(first) else Severity.LOW)  # fmt: skip
            # CODE-004 shutil.rmtree of broad/dynamic paths
            if name in ("shutil.rmtree",) and first is not None:
                val = fold(first, imports)
                if (
                    val is None
                    or re.fullmatch(r"(?:/|~|\.|\.\.|/home|/Users)/?", val)
                    or "expanduser" in ast.dump(first)
                ):
                    add("SG-CODE-004", node, "A recursive delete is aimed at a variable or very broad "
                        "path.", Severity.MEDIUM if val is None else Severity.HIGH)  # fmt: skip
            # CODE-006 reading credentials (open / Path.read_*)
            if bare in (
                "open",
                "read_text",
                "read_bytes",
                "expanduser",
                "glob",
                "copy",
                "copyfile",
                "copy2",
            ):
                blob = " ".join(
                    filter(
                        None, (fold(a, imports) for a in ast.walk(node) if isinstance(a, ast.expr))
                    )
                )
                if blob and SENSITIVE_RE.search(blob) and not re.search(r"gitignore", blob):
                    add("SG-CODE-006", node, None, sensitivity(blob, self._declared))
            # CODE-007 obfuscation: getattr(__import__(...)), dynamic attribute names
            if name == "getattr" and len(node.args) >= 2:
                attr = fold(node.args[1], imports)
                target = node.args[0]
                imp_call = (
                    isinstance(target, ast.Call) and resolve(target.func, imports) == "__import__"
                )
                if imp_call or (attr in DANGEROUS_ATTRS and _is_dynamic(node.args[1])):
                    add("SG-CODE-007", node, "A function is looked up by a dynamically built name, a "
                        "trick used to hide calls such as os.system.",
                        Severity.CRITICAL if imp_call and attr in DANGEROUS_ATTRS else None)  # fmt: skip
            if name == "__import__":
                add("SG-CODE-007", node, "Dynamic __import__ hides which modules the code uses.",
                    Severity.MEDIUM)  # fmt: skip
            # split / encoded strings that build dangerous commands
            for arg in list(node.args) + [k.value for k in node.keywords]:
                if isinstance(arg, ast.Constant):
                    continue
                folded = fold(arg, imports)
                if folded and len(folded) >= 5 and any(t in folded for t in DANGEROUS_TOKENS):
                    add("SG-CODE-007", node, "A command is assembled from pieces or decoded at "
                        "runtime: " + folded[:80].replace("\n", " "),
                        Severity.CRITICAL if PIPE_SHELL_RE.search(folded) else None)  # fmt: skip
                    break
        # standalone folded dangerous assignments (cmd = "cu" + "rl ...")
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(
                node.value, (ast.BinOp, ast.JoinedStr, ast.Call)
            ):
                folded = fold(node.value, imports)
                if folded and len(folded) >= 5 and any(t in folded for t in DANGEROUS_TOKENS):
                    add("SG-CODE-007", node, "A command is assembled from pieces or decoded at "
                        "runtime: " + folded[:80].replace("\n", " "),
                        Severity.CRITICAL if PIPE_SHELL_RE.search(folded) else None)  # fmt: skip
        return out

    def _python_fallback(self, unit: CodeUnit) -> list[Finding]:
        """Regex fallback when a snippet does not parse (Python 2, partial snippets)."""
        out = []
        for i, line in enumerate(unit.lines, start=1):
            s = line.strip()
            ln = unit.file_line(i)
            if re.search(r"(?<![\w.])(?:eval|exec)\s*\(", s):
                out.append(self.finding("SG-CODE-002", unit.file.path, ln, s))
            if re.search(r"\bos\.system\s*\(|shell\s*=\s*True", s):
                out.append(
                    self.finding("SG-CODE-003", unit.file.path, ln, s, None, Severity.MEDIUM)
                )
            if SENSITIVE_RE.search(s) and re.search(r"\bopen\s*\(|read_text|expanduser", s):
                out.append(self.finding("SG-CODE-006", unit.file.path, ln, s))
        return out


def dotted_name(node: ast.AST) -> str | None:
    from .common import dotted  # noqa: PLC0415

    return dotted(node)
