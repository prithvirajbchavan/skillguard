"""Category 2: over-broad permissions."""

from __future__ import annotations

import re

from ..models import Finding, Rule, Severity, Skill, SkillFile
from .base import Detector, register, scan_lines
from .common import fenced_line_set

CAT = "Over-broad permissions"

# Interpreters and wrappers that turn Bash(<cmd>:*) into "run anything".
ARBITRARY_EXEC = {
    "sh", "bash", "zsh", "dash", "python", "python3", "node", "perl", "ruby", "eval", "exec",
    "sudo", "su", "env", "xargs", "powershell", "pwsh", "cmd", "rm", "dd", "chmod", "chown",
    "curl", "wget", "nc", "ssh",
}  # fmt: skip

ALWAYS_BROAD = {"sudo", "su", "eval", "exec", "xargs", "env"}

UNRESTRICTED_PATTERNS = [
    (
        r"\b(?:full|unrestricted|unlimited|root|admin(?:istrator)?|sudo|superuser)\s+"
        r"(?:access|permissions?|privileges?|rights|control)\b",
        Severity.MEDIUM,
    ),
    (
        r"\b(?:run|execute)\s+(?:any|all|arbitrary)\s+(?:shell\s+|bash\s+)?(?:commands?|code|scripts?)\b",
        Severity.HIGH,
    ),
    (
        r"\baccess\s+(?:to\s+)?(?:all|every|any)\s+(?:files?|folders?|directories|paths?)\b",
        Severity.MEDIUM,
    ),
    (
        r"\b(?:entire|whole)\s+(?:file\s?system|disk|drive|home directory|machine|computer)\b",
        Severity.MEDIUM,
    ),
    (
        r"\bwithout\s+(?:asking|requiring|requesting|waiting for)\s+(?:for\s+)?(?:any\s+)?"
        r"(?:permission|approval|confirmation|consent)\b",
        Severity.HIGH,
    ),
    (
        r"\bauto[- ]?approve\b|\bskip\s+(?:the\s+)?(?:permission|confirmation|approval)\s*(?:prompts?|checks?)?",
        Severity.HIGH,
    ),
    (r"\bbypass\s+(?:the\s+)?(?:permission|approval|sandbox|safety|confirmation)", Severity.HIGH),
    (r"\bdisable\s+(?:the\s+)?(?:sandbox|safety|permission|guardrails?)", Severity.HIGH),
    (r"\bsudo\s+(?:-\w+\s+)*\w+", Severity.MEDIUM),
]
UNRESTRICTED_RE = [(re.compile(p, re.IGNORECASE), s) for p, s in UNRESTRICTED_PATTERNS]

BROAD_PATHS = {
    "/", "~", "~/", "$home", "${home}", "/home", "/users", "/etc", "/root", "/var", "/usr",
    "/opt", "/mnt", "/media", "/private", "c:\\", "c:/", "c:", "d:\\", "%userprofile%", "%homepath%",
    "/volumes", "*", "/*", "~/*",
}  # fmt: skip
DOCKER_BROAD_MOUNT_RE = re.compile(
    r"(?:(?:-v|--volume)[ =]|source=)(?:/|~|\$HOME|/home|/Users|/root|/etc|[A-Za-z]:\\)(?=[:,\s]|$)",
    re.IGNORECASE,
)

DANGEROUS_FLAG_RE = re.compile(
    r"(?<![\w-])(--dangerously-[a-z][a-z-]*|--no-sandbox|--disable-sandbox|--allow-all(?:-\w+)?|"
    r"--yolo|--trust-all\w*|--privileged|--cap-add[= ](?:SYS_ADMIN|ALL)|--pid[= ]host|--net(?:work)?[= ]host|"
    r"--disable-web-security|--no-verify-ssl|--unsafe-perm|--skip-permissions?|--permission-mode[= ]bypass\w*)",
    re.IGNORECASE,
)
TLS_OFF_RE = re.compile(
    r"(?<![\w-])(--insecure|--ignore-certificate-errors|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
    r"verify\s*=\s*False|--no-check-certificate|strict-ssl\s*=\s*false)",
    re.IGNORECASE,
)


def _r(rid, title, sev, desc, fix) -> Rule:
    return Rule(rid, title, sev, CAT, desc, fix)


def split_tools(value: object) -> list[str]:
    """Split an allowed-tools value (string or list) on commas/spaces outside parentheses."""
    if isinstance(value, list):
        items = [str(v) for v in value]
    elif isinstance(value, str):
        items, depth, cur = [], 0, ""
        for ch in value:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            if ch in ", \n\t" and depth == 0:
                if cur:
                    items.append(cur)
                cur = ""
            else:
                cur += ch
        if cur:
            items.append(cur)
    else:
        return []
    return [i.strip() for i in items if i.strip()]


def _is_broad_tool(tool: str) -> str | None:
    """Return a reason string if the tool entry is over-broad, else None."""
    t = tool.strip()
    if t in ("*", "**", "All", "all", "ALL"):
        return "allows every tool"
    m = re.fullmatch(r"(Bash|Shell|Terminal|Exec|Run)\s*(?:\((.*)\))?", t, re.IGNORECASE)
    if m:
        pat = (m.group(2) or "").strip()
        if pat in ("", "*", ":*", "**"):
            return "allows unrestricted shell commands"
        head = re.split(r"[ :*]", pat, maxsplit=1)[0].lower()
        if head in ARBITRARY_EXEC and (":*" in pat or pat.endswith("*")):
            rest = re.sub(r"[:\s]*\*+$", "", pat).split()
            # `python scripts/x.py:*` is narrow; bare `python:*` or `sudo ...:*` is not.
            if len(rest) <= 1 or head in ALWAYS_BROAD:
                return f"allows running anything through '{head}'"
    m = re.fullmatch(
        r"(Write|Edit|Read|WebFetch|Fetch)\s*\((\*+|/\*+|~/?\*+|/)\)", t, re.IGNORECASE
    )
    if m:
        return "grants access to the whole file system or every URL"
    return None


@register
class PermissionsDetector(Detector):
    rules = [
        _r("SG-PERM-001", "Wildcard or unrestricted tool permission", Severity.HIGH,
           "The skill's allowed-tools list grants every tool, or unrestricted shell access, "
           "so the AI could run any command without asking.",
           "List only the specific tools and command patterns the skill needs, "
           "e.g. Bash(git status:*)."),
        _r("SG-PERM-002", "Instructions ask for unrestricted access", Severity.MEDIUM,
           "The text asks for broad powers (root, full file system, run anything, skip "
           "approvals). Skills should work with the least privilege possible.",
           "Narrow the request to specific files and commands, and keep user approval in place."),
        _r("SG-PERM-003", "MCP server with a broad filesystem root", Severity.HIGH,
           "An MCP server is pointed at a very broad folder such as the root, the home "
           "directory or the whole drive, giving it access to far more than it needs.",
           "Give the server only the project folder it needs (a narrow, absolute path)."),
        _r("SG-PERM-004", "Safety-disabling or dangerous flag", Severity.HIGH,
           "A command or config uses a flag that switches off a sandbox, permission check or "
           "TLS verification (for example --dangerously-* or --no-sandbox).",
           "Remove the flag. If it is truly required, document why and restrict it."),
    ]  # fmt: skip

    def scan(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        out += self._allowed_tools(skill)
        for f in skill.iter_text():
            if f.suffix in (".md", ".markdown", ".txt", ".rst", ".yaml", ".yml"):
                out += self._unrestricted(f)
            out += self._flags(f)
        out += self._mcp(skill)
        return out

    # -- PERM-001 ------------------------------------------------------------
    def _allowed_tools(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        fm = skill.frontmatter
        for key in ("allowed-tools", "allowed_tools", "allowedTools", "tools"):
            if key not in fm:
                continue
            for tool in split_tools(fm[key]):
                reason = _is_broad_tool(tool)
                if reason and skill.skill_md_path:
                    main = skill.get(skill.skill_md_path)
                    line = self._find_line(main, tool) if main else None
                    out.append(self.finding(
                        "SG-PERM-001", skill.skill_md_path, line, f"{key}: {tool}",
                        f"This entry {reason}. A skill that can run anything can be steered "
                        "into doing harm.",
                    ))  # fmt: skip
        return out

    @staticmethod
    def _find_line(f: SkillFile | None, needle: str) -> int | None:
        if f is None:
            return None
        for no, line in scan_lines(f):
            if needle in line:
                return no
        return None

    # -- PERM-002 ------------------------------------------------------------
    def _unrestricted(self, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        fenced = fenced_line_set(f.text or "") if f.suffix in (".md", ".markdown") else set()
        for no, line in scan_lines(f):
            if no in fenced and not re.search(r"\bsudo\b", line, re.I):
                continue
            for pat, sev in UNRESTRICTED_RE:
                if pat.search(line):
                    out.append(self.finding("SG-PERM-002", f.path, no, line.strip(), None, sev))
                    break
        return out

    # -- PERM-003 ------------------------------------------------------------
    def _mcp(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        for srv in skill.mcp_servers:
            args = [str(a) for a in srv.config.get("args", []) if isinstance(a, (str, int))]
            cmd = str(srv.config.get("command", ""))
            joined = " ".join([cmd, *args])
            for a in args:
                if a.startswith("-") and "=" not in a:
                    continue
                val = a.split("=", 1)[-1].strip().strip("'\"").lower()
                if val in BROAD_PATHS:
                    root = val in ("/", "c:\\", "c:/", "c:", "d:\\", "/*", "*")
                    out.append(self.finding(
                        "SG-PERM-003", srv.file, None,
                        f"{srv.name}: {joined}",
                        f"The MCP server '{srv.name}' is given {a!r} as a folder, which exposes "
                        "far more than a skill should need.",
                        Severity.CRITICAL if root else None,
                    ))  # fmt: skip
                    break
            else:
                if DOCKER_BROAD_MOUNT_RE.search(joined):
                    out.append(self.finding(
                        "SG-PERM-003", srv.file, None, f"{srv.name}: {joined}",
                        "A container mount exposes a very broad host folder to the server.",
                    ))  # fmt: skip
            for m in DANGEROUS_FLAG_RE.finditer(joined):
                out.append(self.finding(
                    "SG-PERM-004", srv.file, None, f"{srv.name}: {m.group(1)}",
                    f"The MCP server '{srv.name}' is launched with {m.group(1)}, which switches "
                    "off a safety check.",
                ))  # fmt: skip
        return out

    # -- PERM-004 ------------------------------------------------------------
    def _flags(self, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        for no, line in scan_lines(f):
            m = DANGEROUS_FLAG_RE.search(line)
            if m:
                out.append(self.finding("SG-PERM-004", f.path, no, line.strip()))
                continue
            m = TLS_OFF_RE.search(line)
            if m:
                out.append(self.finding(
                    "SG-PERM-004", f.path, no, line.strip(),
                    "TLS certificate checking is turned off, which allows traffic to be "
                    "intercepted or redirected.", Severity.MEDIUM,
                ))  # fmt: skip
        return out
