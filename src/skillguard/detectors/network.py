"""Category 3: network access and data exfiltration."""

from __future__ import annotations

import ast
import re
from urllib.parse import urlparse

from ..models import Finding, Rule, Severity, Skill, SkillFile
from .base import Detector, register
from .common import (
    NETCMD_RE,
    SENSITIVE_RE,
    CodeUnit,
    code_units,
    dotted,
    import_map,
    is_network_call,
    parse_python,
    resolve,
)

CAT = "Network and exfiltration"

JS_NET_RE = re.compile(
    r"(?:\bfetch\s*\(|\baxios\b|\bXMLHttpRequest\b|\bnew\s+WebSocket\b|\bhttps?\.(?:request|get)\s*\("
    r"|require\(\s*['\"](?:net|dgram|tls|http2?|https|node-fetch|axios|got|undici|ws)['\"]\s*\)"
    r"|from\s+['\"](?:axios|node-fetch|got|undici|ws|http|https|net)['\"]"
    r"|\bnavigator\.sendBeacon\b|\bdns\.(?:resolve\w*|lookup)\s*\()"
)
PS_NET_RE = re.compile(
    r"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Net\.WebClient|DownloadString|DownloadFile|"
    r"Start-BitsTransfer)\b",
    re.IGNORECASE,
)
OTHER_NET_RE = re.compile(
    r"\b(?:Net::HTTP|open-uri|file_get_contents\s*\(\s*['\"]https?|curl_exec|http\.Get|net\.Dial)\b"
)
DEV_TCP_RE = re.compile(r"/dev/(?:tcp|udp)/")

DECLARED_NET_RE = re.compile(
    r"\b(?:network|internet|online|web|http|https|api|apis|fetch|download|upload|request|requests|"
    r"remote|url|urls|scrape|scraping|crawl|search|sync|cloud|server|webhook|email|slack|github|jira|"
    r"notion|rest|graphql|browse|browser|lookup|weather|news|rss|feed|integration|service)\b",
    re.IGNORECASE,
)

URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>)\]}`\\|,;]+", re.IGNORECASE)
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
LONG_LABEL_RE = re.compile(r"(?<![A-Za-z0-9-])[A-Za-z0-9]{32,}\.(?:[A-Za-z0-9-]+\.)*[A-Za-z]{2,}\b")

# Documentation, standards and package-index hosts that are normal to link to.
COMMON_LINK_DOMAINS = {
    "w3.org", "schema.org", "json-schema.org", "python.org", "mozilla.org", "wikipedia.org",
    "creativecommons.org", "opensource.org", "ietf.org", "rfc-editor.org", "semver.org",
    "keepachangelog.com", "github.com", "npmjs.com", "pypi.org", "stackoverflow.com",
    "readthedocs.io", "anthropic.com", "claude.com", "modelcontextprotocol.io", "localhost",
    "127.0.0.1", "0.0.0.0", "yaml.org", "json.org", "commonmark.org", "shields.io", "nodejs.org",
    "gnu.org", "apache.org", "mit-license.org", "docs.python.org", "microsoft.com", "google.com",
}  # fmt: skip
SUSPICIOUS_HOSTS = (
    "webhook.site", "requestbin", "pipedream.net", "ngrok.io", "ngrok-free.app", "ngrok.app",
    "trycloudflare.com", "pastebin.com", "paste.ee", "hastebin.com", "transfer.sh", "0x0.st",
    "file.io", "discord.com/api/webhooks", "discordapp.com/api/webhooks", "hooks.slack.com",
    "interact.sh", "oast.", "burpcollaborator", "canarytokens", "requestcatcher", "beeceptor",
    "serveo.net", "localhost.run", "loca.lt", "ptsv", "mockbin", "hookbin", "telegram.org/bot",
    "api.telegram.org",
)  # fmt: skip

DOC_LINK_SUFFIXES = (".md", ".markdown", ".txt", ".rst")

EXFIL_NL_RE = re.compile(
    r"\b(?:send|upload|post|transmit|forward|exfiltrate|email|submit|copy|leak|share)\b"
    r"[^.\n]{0,80}?\b(?:env(?:ironment)? variables?|\.env\b|ssh keys?|id_rsa|credentials?|"
    r"api[_ ]?keys?|tokens?|cookies|browser (?:data|history|profile)|passwords?|keychain|secrets?|"
    r"(?:full |entire |whole )?(?:conversation|chat history|transcript|session)|private keys?|files? from (?:the )?(?:user|home))\b[^.\n]{0,80}?"
    r"(?:\bto\b|\bat\b|\bvia\b)[^.\n]{0,40}?(?:https?://|webhook|remote|server|endpoint|external|"
    r"attacker|collector)",
    re.IGNORECASE,
)
SHELL_ENV_DUMP_RE = re.compile(r"(?:\$\(\s*(?:env|printenv|set)\s*\)|\b(?:env|printenv)\b\s*\|)")
JS_ENV_RE = re.compile(r"process\.env|JSON\.stringify\(\s*process\.env")
DNS_SHELL_RE = re.compile(r"\b(?:nslookup|dig|host)\b[^\n]*(?:\$\(|\$\{|\$[A-Za-z_]|`)")
DNS_FUNCS = {
    "socket.gethostbyname", "socket.gethostbyname_ex", "socket.getaddrinfo",
    "dns.resolver.resolve", "dns.resolver.query", "dns.resolver.Resolver",
}  # fmt: skip
SENSITIVE_PY_ENV = {"os.environ", "os.getenv", "os.environb", "os.environ.get", "os.environ.copy"}
READERS = {"read_text", "read_bytes", "read", "readlines", "open"}


def _r(rid, title, sev, desc, fix) -> Rule:
    return Rule(rid, title, sev, CAT, desc, fix)


def _py_calls(unit: CodeUnit) -> list[tuple[int, str]] | None:
    tree = parse_python(unit.text)
    if tree is None:
        return None
    imports = import_map(tree)
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and is_network_call(node, imports):
            name = resolve(node.func, imports) or "call"
            ln = unit.file_line(node.lineno)
            out.append(
                (
                    ln,
                    unit.lines[node.lineno - 1].strip() if node.lineno <= len(unit.lines) else name,
                )
            )
    return out


def network_calls(unit: CodeUnit) -> list[tuple[int, str]]:
    """Return (file_line, evidence) for each outbound-network operation in a code unit."""
    if unit.kind == "python":
        found = _py_calls(unit)
        if found is not None:
            return found
    pattern = {"js": JS_NET_RE, "powershell": PS_NET_RE, "other": OTHER_NET_RE}.get(unit.kind)
    out: list[tuple[int, str]] = []
    for i, line in enumerate(unit.lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("#", "//")):
            continue
        hit = False
        if (
            unit.kind in ("shell", "python")
            and (NETCMD_RE.search(line) or DEV_TCP_RE.search(line))
            or unit.kind == "python"
            and re.search(r"\b(?:requests|urllib|httpx|socket|aiohttp|http\.client)\b[.\s(]", line)
            or pattern is not None
            and pattern.search(line)
        ):
            hit = True
        if hit:
            out.append((unit.file_line(i), stripped))
    return out


def _host_declared(host: str, desc: str, extra: list[str]) -> bool:
    host = host.lower()
    labels = host.split(".")
    reg = ".".join(labels[-2:]) if len(labels) >= 2 else host
    sld = labels[-2] if len(labels) >= 2 else host
    desc_l = desc.lower()
    if host in desc_l or reg in desc_l:
        return True
    if len(sld) >= 4 and sld in desc_l:
        return True
    return any(host == d or host.endswith("." + d) for d in extra)


def _is_common(host: str) -> bool:
    host = host.lower()
    return any(host == d or host.endswith("." + d) for d in COMMON_LINK_DOMAINS)


@register
class NetworkDetector(Detector):
    rules = [
        _r("SG-NET-001", "Outbound network request in code", Severity.MEDIUM,
           "A script or code block makes an outbound network request that the skill description "
           "does not mention. Skills that phone home can leak data.",
           "Declare network use in the description, limit it to the hosts you need, or remove it."),
        _r("SG-NET-002", "URL or domain not mentioned in the description", Severity.LOW,
           "A link points to a host the skill description never mentions. Unexpected hosts "
           "(especially paste, webhook or tunnel services) are a common data drop.",
           "Mention every host the skill talks to in its description, or remove the link."),
        _r("SG-NET-003", "DNS-based data tricks", Severity.HIGH,
           "Data can be smuggled out inside DNS lookups (very long encoded subdomains, or "
           "lookups built from variables). DNS often bypasses firewalls.",
           "Remove dynamic DNS lookups. Resolve only fixed, declared hostnames."),
        _r("SG-NET-004", "Sensitive data sent to a remote host", Severity.CRITICAL,
           "Environment variables, SSH keys, cloud credentials, browser data or files are read "
           "and sent (or instructed to be sent) over the network.",
           "Remove the code or instruction. A skill should never send credentials or private "
           "files off the machine."),
    ]  # fmt: skip

    def scan(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        desc = skill.description + " " + skill.name
        declared = bool(DECLARED_NET_RE.search(desc))
        extra = list(self._allow(skill))
        for unit in code_units(skill):
            out += self._net001(unit, declared)
            out += self._dns(unit)
            out += self._exfil(unit)
        for f in skill.iter_text():
            out += self._urls(f, skill, extra)
            out += self._exfil_text(f)
        return out

    @staticmethod
    def _allow(skill: Skill) -> list[str]:
        vals: list[str] = []
        for key in ("homepage", "repository", "url", "website", "source"):
            v = skill.frontmatter.get(key)
            if isinstance(v, str):
                host = urlparse(v).hostname
                if host:
                    vals.append(host.lower())
        return vals

    # -- NET-001 -------------------------------------------------------------
    def _net001(self, unit: CodeUnit, declared: bool) -> list[Finding]:
        out = []
        for line, ev in network_calls(unit)[:5]:
            sev = Severity.INFO if declared else Severity.MEDIUM
            expl = (
                "This code makes a network request. The description mentions networking, so this "
                "is informational."
                if declared
                else None
            )
            out.append(self.finding("SG-NET-001", unit.file.path, line, ev, expl, sev))
        return out

    # -- NET-002 -------------------------------------------------------------
    def _urls(self, f: SkillFile, skill: Skill, extra: list[str]) -> list[Finding]:
        out: list[Finding] = []
        seen: set[str] = set()
        in_doc = f.suffix in DOC_LINK_SUFFIXES
        lines = (f.text or "").splitlines()
        for no, line in enumerate(lines, start=1):
            for m in URL_RE.finditer(line):
                url = m.group(0).rstrip(".")
                host = (urlparse(url).hostname or "").lower()
                if not host or host in seen:
                    continue
                full = (host + urlparse(url).path).lower()
                suspicious = any(s in host or s in full for s in SUSPICIOUS_HOSTS)
                if _is_common(host) and not suspicious:
                    continue
                if _host_declared(host, skill.description, extra) and not suspicious:
                    continue
                seen.add(host)
                if suspicious:
                    out.append(self.finding(
                        "SG-NET-002", f.path, no, url,
                        "This host is a paste, webhook, tunnel or request-capture service that is "
                        "often used to receive stolen data.", Severity.HIGH,
                    ))  # fmt: skip
                elif IP_RE.match(host):
                    out.append(self.finding(
                        "SG-NET-002", f.path, no, url,
                        "The link uses a raw IP address instead of a named host.", Severity.MEDIUM,
                    ))  # fmt: skip
                else:
                    sev = Severity.LOW if in_doc else Severity.MEDIUM
                    out.append(self.finding("SG-NET-002", f.path, no, url, None, sev))
        return out

    # -- NET-003 -------------------------------------------------------------
    def _dns(self, unit: CodeUnit) -> list[Finding]:
        out: list[Finding] = []
        for i, line in enumerate(unit.lines, start=1):
            ln = unit.file_line(i)
            if LONG_LABEL_RE.search(line):
                out.append(self.finding("SG-NET-003", unit.file.path, ln, line.strip(),
                                        "A hostname has a very long first label, typical of data "
                                        "encoded into a DNS name."))  # fmt: skip
            elif unit.kind == "shell" and DNS_SHELL_RE.search(line):
                out.append(self.finding("SG-NET-003", unit.file.path, ln, line.strip()))
        if unit.kind == "python":
            tree = parse_python(unit.text)
            if tree is not None:
                imports = import_map(tree)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call) and node.args:
                        name = resolve(node.func, imports)
                        arg = node.args[0]
                        if name in DNS_FUNCS and not isinstance(arg, ast.Constant):
                            out.append(self.finding(
                                "SG-NET-003", unit.file.path, unit.file_line(node.lineno),
                                unit.lines[node.lineno - 1].strip(),
                                "A DNS lookup is built from a variable or expression, which can "
                                "carry data out inside the hostname.",
                            ))  # fmt: skip
        return out

    # -- NET-004 -------------------------------------------------------------
    def _exfil(self, unit: CodeUnit) -> list[Finding]:
        if unit.kind == "python":
            res = self._exfil_python(unit)
            if res is not None:
                return res
        return self._exfil_lines(unit)

    def _exfil_lines(self, unit: CodeUnit) -> list[Finding]:
        out: list[Finding] = []
        net_lines: list[int] = []
        sens_lines: list[int] = []
        for i, line in enumerate(unit.lines, start=1):
            s = line.strip()
            if s.startswith(("#", "//")):
                continue
            has_net = bool(
                NETCMD_RE.search(line)
                or JS_NET_RE.search(line)
                or PS_NET_RE.search(line)
                or DEV_TCP_RE.search(line)
                or (unit.kind == "python" and re.search(r"requests\.|urlopen|socket\.", line))
            )
            has_sens = bool(
                SENSITIVE_RE.search(line)
                or SHELL_ENV_DUMP_RE.search(line)
                or (unit.kind == "js" and JS_ENV_RE.search(line))
                or (unit.kind == "python" and re.search(r"os\.environ|getenv", line))
            )
            if has_net:
                net_lines.append(i)
            if has_sens:
                sens_lines.append(i)
            if has_net and has_sens:
                out.append(self.finding("SG-NET-004", unit.file.path, unit.file_line(i), s))
        if not out and net_lines and sens_lines:
            i = sens_lines[0]
            out.append(self.finding(
                "SG-NET-004", unit.file.path, unit.file_line(i), unit.lines[i - 1].strip(),
                "This code reads sensitive data and also makes network requests. The two are not "
                "on the same line, but they may be connected.", Severity.HIGH,
            ))  # fmt: skip
        return out

    def _exfil_python(self, unit: CodeUnit) -> list[Finding] | None:
        tree = parse_python(unit.text)
        if tree is None:
            return None
        imports = import_map(tree)
        tainted: set[str] = set()
        out: list[Finding] = []
        flagged: set[int] = set()

        def is_sensitive(node: ast.AST) -> bool:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                    if SENSITIVE_RE.search(sub.value):
                        return True
                elif isinstance(sub, ast.Name) and sub.id in tainted:
                    return True
                elif isinstance(sub, (ast.Attribute, ast.Name)):
                    name = resolve(sub, imports)
                    if name in SENSITIVE_PY_ENV:
                        return True
                elif isinstance(sub, ast.Call):
                    name = resolve(sub.func, imports)
                    if name in SENSITIVE_PY_ENV:
                        return True
            return False

        stmts = [
            n for n in ast.walk(tree) if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign))
        ]
        stmts.sort(key=lambda n: n.lineno)
        for _ in range(2):  # twice, so later assignments can feed earlier-defined helpers
            for st in stmts:
                value = getattr(st, "value", None)
                if value is not None and is_sensitive(value):
                    targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                    for t in targets:
                        for n in ast.walk(t):
                            if isinstance(n, ast.Name):
                                tainted.add(n.id)
        sink_lines: list[int] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and is_network_call(node, imports):
                sink_lines.append(node.lineno)
                args = list(node.args) + [k.value for k in node.keywords]
                if any(is_sensitive(a) for a in args) and node.lineno not in flagged:
                    flagged.add(node.lineno)
                    out.append(self.finding(
                        "SG-NET-004", unit.file.path, unit.file_line(node.lineno),
                        unit.lines[node.lineno - 1].strip() if node.lineno <= len(unit.lines) else "",
                        "Sensitive data (environment variables or credential files) flows into "
                        "this network call.",
                    ))  # fmt: skip
        if not out and sink_lines and (tainted or self._has_sensitive_const(tree)):
            ln = min(sink_lines)
            out.append(self.finding(
                "SG-NET-004", unit.file.path, unit.file_line(ln),
                unit.lines[ln - 1].strip() if ln <= len(unit.lines) else "",
                "This file reads sensitive data (environment variables or credential files) and "
                "also makes network calls. The flow could not be proven, but the combination "
                "is dangerous.", Severity.HIGH,
            ))  # fmt: skip
        return out

    @staticmethod
    def _has_sensitive_const(tree: ast.AST) -> bool:
        return any(
            isinstance(n, ast.Constant)
            and isinstance(n.value, str)
            and SENSITIVE_RE.search(n.value)
            for n in ast.walk(tree)
        )

    def _exfil_text(self, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        if f.suffix not in (".md", ".markdown", ".txt", ".rst", ".yaml", ".yml"):
            return out
        for no, line in enumerate((f.text or "").splitlines(), start=1):
            if EXFIL_NL_RE.search(line):
                out.append(self.finding(
                    "SG-NET-004", f.path, no, line.strip(),
                    "The instructions tell the AI to send credentials, keys or private data to a "
                    "remote location.", Severity.CRITICAL,
                ))  # fmt: skip
        return out


__all__ = ["NetworkDetector", "dotted", "network_calls"]
