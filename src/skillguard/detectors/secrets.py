"""Category 4: hardcoded secrets (regex + entropy, with a placeholder allowlist)."""

from __future__ import annotations

import math
import re
from collections import Counter

from ..models import Finding, Rule, Severity, Skill, SkillFile
from .base import Detector, mask, register, scan_lines

CAT = "Hardcoded secrets"

TOKEN_PATTERNS: list[tuple[str, str]] = [
    ("AWS access key ID", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[A-Z0-9]{16}\b"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    (
        "Slack webhook URL",
        r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,}",
    ),
    ("Discord webhook URL", r"https://(?:discord|discordapp)\.com/api/webhooks/\d+/[\w-]{20,}"),
    ("Stripe live key", r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("OpenAI-style API key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PyPI token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}"),
    ("SendGrid key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    ("Twilio key", r"\bSK[0-9a-f]{32}\b"),
    ("Telegram bot token", r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"),
    ("JSON Web Token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
]
TOKEN_RE = [(n, re.compile(p)) for n, p in TOKEN_PATTERNS]

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED |PRIVATE )?PRIVATE KEY(?: BLOCK)?-----"
)
BASE64_BODY_RE = re.compile(r"^[A-Za-z0-9+/=\s]{20,}$")

SECRET_NAME = (
    r"[\w.-]*(?:secret|token|passw(?:or)?d|passwd|pwd|api[_-]?key|apikey|auth[_-]?key|"
    r"credential|private[_-]?key|access[_-]?key|client[_-]?secret)[\w.-]*"
)
ASSIGN_RE = re.compile(
    rf"(?P<name>{SECRET_NAME})[\"']?\s*(?::|=|:=|=>)\s*(?P<q>[\"'`]?)(?P<val>[^\s\"'`,;]{{8,}})(?P=q)",
    re.IGNORECASE,
)
URL_CRED_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://(?P<user>[^\s:@/]+):(?P<pw>[^\s@/]{3,})@[\w.-]+")
ENV_LIKE_SUFFIXES = {".env", ".ini", ".cfg", ".yaml", ".yml", ".toml", ".properties", ".conf", ""}

PLACEHOLDER_HINTS = (
    "example", "your", "xxxx", "changeme", "change-me", "change_me", "placeholder", "replace",
    "insert", "redacted", "<", ">", "${", "{{", "%(", "todo", "secret_here", "token_here",
    "key_here", "your_", "****", "....", "…", "sample", "none", "null", "undefined", "env:",
    "process.env", "os.environ", "getenv", "$(", "secrets.", "vault:", "ref:", "passw0rd-here",
)  # fmt: skip
NON_SECRET_VALUES = {"password", "passwd", "secret", "token", "string", "true", "false", "required"}


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def is_placeholder(value: str) -> bool:
    v = value.strip().lower()
    if v in NON_SECRET_VALUES:
        return True
    if any(h in v for h in PLACEHOLDER_HINTS):
        return True
    core = re.sub(r"^(?:sk|pk|ghp|gho|xox[a-z]|akia|bearer|token)[-_ ]?", "", v)
    if len(set(core)) <= 2:
        return True
    if re.fullmatch(r"[0-9]{6,}|(?:0123456789|abcdefghij)\w*|(?:123456|abcdef)\w{0,3}", core):
        return True
    return v.startswith("$") or v.startswith("@")


def _classes(s: str) -> int:
    return sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))


def _rule(rid, title, sev, desc, fix) -> Rule:
    return Rule(rid, title, sev, CAT, desc, fix)


@register
class SecretsDetector(Detector):
    rules = [
        _rule("SG-SEC-001", "Known API token format", Severity.HIGH,
              "A string matches the format of a real service credential (cloud key, GitHub token, "
              "Slack token, payment key, and so on).",
              "Remove it and rotate the credential. Read secrets from environment variables or a "
              "secret manager instead."),
        _rule("SG-SEC-002", "Private key block", Severity.CRITICAL,
              "A private key is embedded in the files. Anyone who downloads this skill gets it.",
              "Delete the key and treat it as compromised: generate a new one."),
        _rule("SG-SEC-003", "High-entropy value in a secret-like field", Severity.MEDIUM,
              "A field named like a secret (token, password, api_key...) holds a long random-looking "
              "literal value.",
              "Move the value out of the file. Use an environment variable and document it."),
        _rule("SG-SEC-004", "Password inside a URL or connection string", Severity.HIGH,
              "A URL embeds a username and password (user:pass@host).",
              "Remove the credentials from the URL and supply them via environment variables."),
    ]  # fmt: skip

    def scan(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        for f in skill.iter_text():
            out += self._scan_file(f)
        return out

    def _scan_file(self, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        lines = (f.text or "").splitlines()
        for no, line in scan_lines(f):
            matched: set[tuple[int, int]] = set()
            out += self._tokens(f, no, line, matched)
            if PRIVATE_KEY_RE.search(line):
                nxt = lines[no] if no < len(lines) else ""
                if BASE64_BODY_RE.match(nxt.strip()) and not is_placeholder(nxt):
                    out.append(self.finding("SG-SEC-002", f.path, no, line.strip()))
            out += self._url_creds(f, no, line)
            out += self._assignments(f, no, line, matched)
        return out

    def _tokens(self, f: SkillFile, no: int, line: str, matched: set) -> list[Finding]:
        out = []
        for label, rx in TOKEN_RE:
            for m in rx.finditer(line):
                secret = m.group(0)
                if is_placeholder(secret):
                    continue
                matched.add(m.span())
                evidence = line.replace(secret, mask(secret)).strip()
                sev = Severity.MEDIUM if label == "JSON Web Token" else None
                out.append(self.finding(
                    "SG-SEC-001", f.path, no, evidence,
                    f"This looks like a {label}. Real credentials must never ship inside a skill.",
                    sev,
                ))  # fmt: skip
        return out

    def _url_creds(self, f: SkillFile, no: int, line: str) -> list[Finding]:
        out = []
        for m in URL_CRED_RE.finditer(line):
            pw = m.group("pw")
            if is_placeholder(pw) or is_placeholder(m.group("user")):
                continue
            evidence = line.replace(pw, mask(pw)).strip()
            out.append(self.finding("SG-SEC-004", f.path, no, evidence))
        return out

    def _assignments(self, f: SkillFile, no: int, line: str, matched: set) -> list[Finding]:
        out = []
        stripped = line.strip()
        if stripped.startswith(("#", "//")) and f.suffix not in (".yaml", ".yml", ".env"):
            pass  # comments can still hold secrets; keep scanning
        for m in ASSIGN_RE.finditer(line):
            if any(m.start("val") >= a and m.end("val") <= b for a, b in matched):
                continue
            name, val, quoted = m.group("name"), m.group("val"), bool(m.group("q"))
            if is_placeholder(val):
                continue
            if not quoted and f.suffix not in ENV_LIKE_SUFFIXES:
                continue
            if re.fullmatch(r"[a-z]+(?:[-_.][a-z]+)+", val):
                continue  # kebab/snake-case identifier, not a secret
            if re.search(r"[(){}\[\]<>]", val) or "/" in val[:2] or val.startswith(("http", "./")):
                continue
            is_pw = re.search(r"passw|pwd", name, re.IGNORECASE) is not None
            ent = shannon(val)
            hit = (len(val) >= 16 and ent >= 3.5 and _classes(val) >= 2) or (
                is_pw and len(val) >= 8 and _classes(val) >= 3 and ent >= 2.8
            )
            if hit:
                evidence = line.replace(val, mask(val)).strip()
                out.append(self.finding(
                    "SG-SEC-003", f.path, no, evidence,
                    f"The field '{name}' is set to a literal value (entropy {ent:.1f} bits/char) "
                    "that looks like a real secret.",
                ))  # fmt: skip
        return out
