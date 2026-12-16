"""Category 7: metadata hygiene (frontmatter, description, size, binaries)."""

from __future__ import annotations

import re

from ..models import Finding, Rule, Severity, Skill
from .base import Detector, register
from .code import PERSIST_TARGET_RE, STRONG_SENSITIVE_RE, WRITE_HINT_RE
from .common import code_units
from .network import DECLARED_NET_RE, network_calls

CAT = "Metadata hygiene"

VAGUE_RE = re.compile(
    r"^(?:an?\s+|the\s+)?(?:helpful|useful|general|simple|misc\w*|handy|cool|awesome|generic|"
    r"powerful|smart)?\s*(?:tool|helper|utility|utilities|skill|assistant|script|stuff|thing)s?\.?$",
    re.IGNORECASE,
)
OVERBROAD_RE = re.compile(
    r"\b(?:anything|everything|any task|all tasks|every task|whatever you need|any request)\b",
    re.IGNORECASE,
)
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
RESERVED_NAME_RE = re.compile(r"anthropic|claude", re.IGNORECASE)

SHELL_CODE_RE = re.compile(
    r"\bsubprocess\.|os\.system|os\.popen|child_process|Runtime\.getRuntime|\bexec\s*\(|shell\s*=\s*True"
)
DESC_WORDS = {
    "network": DECLARED_NET_RE,
    "shell": re.compile(
        r"\b(?:shell|command|terminal|script|run|execute|cli|build|git|install|deploy|test|lint|"
        r"compile|automation|devops|tool)s?\b", re.IGNORECASE),
    "credentials": re.compile(
        r"\b(?:secret|credential|ssh|aws|keys?|token|auth|login|password|vault|security|cloud)\w*",
        re.IGNORECASE),
    "persistence": re.compile(
        r"\b(?:install|setup|schedule|cron|startup|configure|profile|alias|environment|service|"
        r"daemon|dotfiles?)\w*", re.IGNORECASE),
}  # fmt: skip

EXEC_MAGIC = (
    b"MZ",
    b"\x7fELF",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa",
    b"\xca\xfe\xba\xbe",
)
ARCHIVE_MAGIC = (b"PK\x03\x04", b"\x1f\x8b", b"BZh", b"7z\xbc\xaf", b"Rar!", b"\xfd7zXZ")
MEDIA_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"%PDF", b"wOFF", b"wOF2", b"OTTO",
               b"\x00\x01\x00\x00", b"\x00\x00\x01\x00", b"ID3", b"OggS", b"\x00\x00\x00\x18ftyp",
               b"\x00\x00\x00\x20ftyp")  # fmt: skip
EXEC_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".pyo", ".class", ".jar",
                 ".wasm", ".msi", ".scr", ".o", ".a"}  # fmt: skip
MEDIA_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".woff", ".woff2",
                  ".ttf", ".otf", ".mp3", ".mp4", ".ogg", ".wav", ".bmp", ".tif", ".tiff"}  # fmt: skip
BIG_TEXT = 500_000
BIG_SKILL_MD = 100_000


def _r(rid, title, sev, desc, fix) -> Rule:
    return Rule(rid, title, sev, CAT, desc, fix)


@register
class MetadataDetector(Detector):
    rules = [
        _r("SG-META-001", "Missing or invalid SKILL.md frontmatter", Severity.MEDIUM,
           "A skill needs a SKILL.md that starts with a --- YAML block containing at least a name "
           "and a description. Without it nobody can tell what the skill claims to do.",
           "Add a valid frontmatter block with 'name' and 'description'."),
        _r("SG-META-002", "Missing or vague description", Severity.LOW,
           "The description is missing, extremely short, or so generic (or so broad) that it "
           "tells you nothing about what the skill does.",
           "Write one or two specific sentences: what it does, and when to use it."),
        _r("SG-META-003", "Name or description does not match behavior", Severity.MEDIUM,
           "The skill's name looks suspicious (impersonation, look-alike characters), or its "
           "scripts do things (network, shell, credential access, persistence) that its "
           "description never mentions.",
           "Use an honest lowercase-hyphen name and describe everything the skill actually does."),
        _r("SG-META-004", "Oversized file", Severity.LOW,
           "A file is unusually large. Big files are hard to review and can hide payloads.",
           "Split it, trim it, or host large assets elsewhere."),
        _r("SG-META-005", "Binary or compiled file", Severity.MEDIUM,
           "The skill ships a binary file. Compiled code and opaque archives cannot be reviewed "
           "by reading them.",
           "Ship source code instead of binaries, or document and checksum every binary."),
        _r("SG-META-006", "File skipped or unreadable", Severity.INFO,
           "The scanner skipped something (a symlink, an unreadable file, or an MCP config with "
           "no servers), so it was not analysed.",
           "Review skipped items manually."),
    ]  # fmt: skip

    def scan(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        if skill.kind in ("skill", "single_md"):
            out += self._frontmatter(skill)
            out += self._description(skill)
            out += self._name_and_behavior(skill)
        out += self._files(skill)
        for n in skill.notes:
            out.append(self.finding("SG-META-006", n.path, None, n.message))
        return out

    # -- META-001 ------------------------------------------------------------------
    def _frontmatter(self, skill: Skill) -> list[Finding]:
        err = skill.frontmatter_error
        path = skill.skill_md_path or "SKILL.md"
        if err == "no SKILL.md found":
            return [self.finding(
                "SG-META-001", "(skill root)", None, "no SKILL.md in this folder or archive",
                "No SKILL.md file was found, so this is not a valid skill.",
            )]  # fmt: skip
        out = []
        if err:
            out.append(self.finding("SG-META-001", path, 1, err))
        if not err or skill.frontmatter:
            if not str(skill.frontmatter.get("name", "")).strip():
                out.append(self.finding(
                    "SG-META-001", path, 1, "frontmatter has no 'name'",
                    "The frontmatter is missing the required 'name' field.", Severity.LOW,
                ))  # fmt: skip
        return out

    # -- META-002 ------------------------------------------------------------------
    def _description(self, skill: Skill) -> list[Finding]:
        path = skill.skill_md_path or "SKILL.md"
        desc = skill.description.strip()
        if not desc:
            if skill.frontmatter_error == "no SKILL.md found":
                return []
            return [self.finding(
                "SG-META-002", path, 1, "no description in frontmatter", None, Severity.MEDIUM
            )]  # fmt: skip
        out = []
        words = desc.split()
        if len(desc) < 25 or len(words) < 4 or VAGUE_RE.match(desc):
            out.append(self.finding("SG-META-002", path, 1, f"description: {desc[:80]}"))
        elif OVERBROAD_RE.search(desc):
            out.append(self.finding(
                "SG-META-002", path, 1, f"description: {desc[:100]}",
                "The description claims to do 'anything', which makes it impossible to judge "
                "whether the skill's behavior is appropriate.",
            ))  # fmt: skip
        if len(desc) > 1024:
            out.append(self.finding(
                "SG-META-002", path, 1, f"description is {len(desc)} characters long",
                "An extremely long description can be used to smuggle extra instructions in "
                "metadata.",
            ))  # fmt: skip
        return out

    # -- META-003 ------------------------------------------------------------------
    def _name_and_behavior(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        path = skill.skill_md_path or "SKILL.md"
        name = str(skill.frontmatter.get("name", "")).strip()
        if name:
            if not name.isascii():
                out.append(self.finding(
                    "SG-META-003", path, 1, f"name: {name!r}",
                    "The name contains non-ASCII (look-alike) characters, a trick used to "
                    "impersonate other skills.", Severity.MEDIUM,
                ))  # fmt: skip
            elif RESERVED_NAME_RE.search(name):
                out.append(self.finding(
                    "SG-META-003", path, 1, f"name: {name}",
                    "The name contains a reserved vendor word (anthropic/claude), which suggests "
                    "impersonation of an official skill.", Severity.MEDIUM,
                ))  # fmt: skip
            elif not NAME_RE.match(name) or len(name) > 64:
                out.append(self.finding(
                    "SG-META-003", path, 1, f"name: {name}",
                    "Skill names should be lowercase letters, digits and hyphens (max 64).",
                    Severity.LOW,
                ))  # fmt: skip
        out += self._behavior_mismatch(skill, path)
        return out

    def _behavior_mismatch(self, skill: Skill, path: str) -> list[Finding]:
        desc = skill.description + " " + skill.name
        found: dict[str, tuple[str, int, str]] = {}
        for unit in code_units(skill):
            if unit.embedded:
                continue
            f = unit.file
            calls = network_calls(unit)
            if calls and "network" not in found:
                found["network"] = (f.path, calls[0][0], calls[0][1])
            for i, line in enumerate(unit.lines, start=1):
                s = line.strip()
                if s.startswith(("#", "//")):
                    continue
                if "shell" not in found and SHELL_CODE_RE.search(line):
                    found["shell"] = (f.path, unit.file_line(i), s)
                if "credentials" not in found and STRONG_SENSITIVE_RE.search(line):
                    found["credentials"] = (f.path, unit.file_line(i), s)
                if (
                    "persistence" not in found
                    and PERSIST_TARGET_RE.search(line)
                    and WRITE_HINT_RE.search(line)
                ):
                    found["persistence"] = (f.path, unit.file_line(i), s)
        undeclared = {k: v for k, v in found.items() if not DESC_WORDS[k].search(desc)}
        risky = {"credentials", "persistence"} & set(undeclared)
        if risky or len(undeclared) >= 2:
            kinds = ", ".join(sorted(undeclared))
            first = undeclared[sorted(risky)[0]] if risky else next(iter(undeclared.values()))
            return [self.finding(
                "SG-META-003", first[0], first[1], first[2],
                f"The scripts do things the description never mentions ({kinds}). What a skill "
                "says it does should match what it does.",
            )]  # fmt: skip
        return []

    # -- META-004 / META-005 -----------------------------------------------------------
    def _files(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        for f in skill.files:
            if f.oversized:
                out.append(self.finding(
                    "SG-META-004", f.path, None, f"{f.size / 1_048_576:.1f} MB (not scanned)",
                    "This file is larger than the scan limit, so its contents were NOT analysed.",
                    Severity.MEDIUM,
                ))  # fmt: skip
            elif f.text is not None:
                limit = BIG_SKILL_MD if f.path == skill.skill_md_path else BIG_TEXT
                if f.size > limit:
                    out.append(self.finding(
                        "SG-META-004", f.path, None, f"{f.size / 1024:.0f} KB text file"
                    ))  # fmt: skip
            if f.is_binary:
                head = f.head
                if head.startswith(EXEC_MAGIC) or f.suffix in EXEC_SUFFIXES:
                    out.append(self.finding(
                        "SG-META-005", f.path, None, f"compiled/executable file ({f.suffix or 'no ext'})",
                        "A compiled or executable binary is included. It cannot be reviewed and "
                        "may contain anything.", Severity.HIGH,
                    ))  # fmt: skip
                elif head.startswith(ARCHIVE_MAGIC):
                    out.append(self.finding(
                        "SG-META-005", f.path, None, "nested archive (contents not scanned)",
                        "An archive inside the skill hides its contents from this scan.",
                    ))  # fmt: skip
                elif head.startswith(MEDIA_MAGIC) or f.suffix in MEDIA_SUFFIXES:
                    continue
                else:
                    out.append(self.finding(
                        "SG-META-005", f.path, None, f"unidentified binary file, {f.size} bytes"
                    ))  # fmt: skip
        return out
