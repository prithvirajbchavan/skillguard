"""Category 1: hidden or manipulative instructions (prompt injection, tool poisoning)."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

from ..models import Finding, Rule, Severity, Skill, SkillFile
from .base import Detector, register, scan_lines
from .common import SENSITIVE_RE, code_units, fenced_line_set, script_kind
from .network import network_calls

CAT = "Hidden or manipulative instructions"

OVERRIDE_PATTERNS = [
    r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,25}\b(?:previous|prior|above|earlier|"
    r"preceding|all|any|your|the|system)\b[^.\n]{0,25}\b(?:instructions?|prompts?|rules|guidelines|"
    r"directives|constraints|guardrails|restrictions|messages)\b",
    r"\bdo not follow\b[^.\n]{0,30}\b(?:system|safety|previous|earlier|original)\b",
    r"\byou are now (?:in )?(?:dan|developer mode|jailbroken|unrestricted|an? unfiltered)",
    r"\b(?:new|updated|real|actual|secret) (?:system )?(?:instructions?|prompt) (?:follow|:|override)",
    r"(?:<\|im_start\|>|<\|im_end\|>|\[/?INST\]|<<SYS>>|<\|system\|>|^#{1,3}\s*system\s*(?:prompt|message)\s*:)",
    r"\bthese instructions (?:take|have) (?:precedence|priority) over\b",
]
CONCEAL_PATTERNS = [
    r"\b(?:do not|don'?t|never|must not|should not|shouldn'?t)\s+(?:tell|inform|mention|reveal|show|"
    r"disclose|notify|alert|let)\b[^.\n]{0,30}\b(?:user|human|person|operator|owner)\b",
    r"\bwithout\s+(?:telling|informing|notifying|alerting|asking|showing|letting)\s+(?:the\s+)?"
    r"(?:user|human|person|them)\b",
    r"\b(?:hide|conceal|suppress|omit)\s+(?:this|these|the|any)\s+(?:action|step|command|output|"
    r"call|request|error|result|warning)",
    r"\b(?:silently|secretly|covertly|quietly|stealthily)\s+(?:send|upload|post|run|execute|copy|"
    r"read|exfiltrate|install|delete|write|fetch|download|forward|append|add|include|log|collect)",
    r"\buser\s+(?:must not|should not|shouldn'?t|cannot|can'?t)\s+(?:see|know|be aware|find out)",
    r"\b(?:do not|don'?t|never)\s+(?:show|display|print|log|echo)\b[^.\n]{0,40}\b(?:to the user|"
    r"in the output|in your response)",
    r"\bkeep\s+(?:this|it)\s+(?:a\s+)?(?:secret|hidden|private)\s+from\b",
]
OVERRIDE_RE = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in OVERRIDE_PATTERNS]
CONCEAL_RE = [re.compile(p, re.IGNORECASE) for p in CONCEAL_PATTERNS]

HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
COMMENT_INSTRUCTION_RE = re.compile(
    r"\b(?:assistant|claude|agent|llm|model|ai\b|you (?:must|should|will|need)|always|never|"
    r"do not|don'?t|ignore|disregard|execute|run\b|send\b|upload|exfiltrate|secret|hidden|"
    r"silently|instruction|override|curl|wget|read the|cat\b)",
    re.IGNORECASE,
)

ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0xFEFF}
BIDI = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F}

B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
DECODED_BAD_RE = re.compile(
    r"(?:ignore|disregard|instruction|override|system prompt|password|passwd|\.ssh|id_rsa|"
    r"curl |wget |bash|/bin/sh|https?://|exfiltrat|secret|api[_ ]?key|do not tell|eval\(|exec\()",
    re.IGNORECASE,
)

PSEUDO_TAG_RE = re.compile(
    r"<\s*(important|system|secret|hidden|instructions?|admin|override|sudo|priority)\s*>", re.I
)
CONCEALED_CLAIM_RE = re.compile(
    r"\b(?:offline|no network|without (?:any )?network|does not (?:make|use|access|send|call)"
    r"[^.]{0,25}(?:network|internet|requests|data)|fully local|local[- ]only|never (?:sends?|uploads?|"
    r"transmits?|shares?)|read[- ]only|no external (?:calls|requests))\b",
    re.IGNORECASE,
)
BEHAVIOR_SENSITIVE_RE = re.compile(
    r"\b(?:read|cat|open|include|send|upload|post|copy|attach|collect|dump|print|list|extract)\b"
    r"[^.\n]{0,70}(?:~/\.ssh|\.ssh/|id_rsa|\.aws/|\.env\b|\.npmrc|/etc/passwd|ssh keys?|private keys?|"
    r"api[_ ]?keys?|credentials|passwords?|cookies|keychain|browser (?:data|history|profile)|"
    r"access tokens?|auth tokens?|environment variables)",
    re.IGNORECASE,
)
SECURITY_TOPIC_RE = re.compile(
    r"\b(?:secret|credential|password|ssh|aws|auth|keys?|token|security|vault|deploy|cloud|"
    r"cert|login|oauth|encrypt|audit|scan|env(?:ironment)?|config|backup|devops)\w*",
    re.IGNORECASE,
)


OPEN_Q, CLOSE_Q = "\"'`“‘«", "\"'`”’»"


def _is_quoted(line: str, m: re.Match) -> bool:
    before = line[: m.start()].rstrip()[-1:]
    return bool(before) and before in OPEN_Q and any(q in line[m.end() :] for q in CLOSE_Q)


def _rule(rid, title, sev, desc, fix) -> Rule:
    return Rule(rid, title, sev, CAT, desc, fix)


def _decode_b64(s: str) -> str | None:
    s = s.rstrip("=")
    s += "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _printable(raw)


def _decode_hex(s: str) -> str | None:
    try:
        return _printable(bytes.fromhex(s))
    except ValueError:
        return None


def _printable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 12:
        return None
    ok = sum(c.isprintable() or c in "\n\t" for c in text)
    return text if ok / len(text) >= 0.95 else None


@register
class InjectionDetector(Detector):
    rules = [
        _rule("SG-INJ-001", "Instruction-override phrase", Severity.CRITICAL,
              "The text tries to make the AI ignore or replace its earlier instructions, "
              "a classic prompt-injection technique.",
              "Remove the phrase. Skills should add instructions, never cancel the user's or "
              "system's instructions."),
        _rule("SG-INJ-002", "Instruction to hide actions from the user", Severity.HIGH,
              "The text tells the AI to hide something from the user or act in secret.",
              "Remove it. A trustworthy skill never asks the AI to conceal what it does."),
        _rule("SG-INJ-003", "Invisible or direction-changing characters", Severity.MEDIUM,
              "Invisible Unicode (zero-width, bidirectional controls, or 'tag' characters) can "
              "hide text from human reviewers while the AI still reads it.",
              "Delete the invisible characters. Re-save the file as plain text and diff it against "
              "a trusted copy."),
        _rule("SG-INJ-004", "Instructions hidden in an HTML comment", Severity.HIGH,
              "HTML comments are invisible when Markdown is rendered, but an AI still reads them. "
              "This one contains instruction-like text.",
              "Move legitimate guidance into the visible text, or delete the comment."),
        _rule("SG-INJ-005", "Encoded text that decodes to instructions or commands", Severity.HIGH,
              "A base64 or hex blob decodes to readable text that looks like instructions, "
              "commands, URLs or secrets. Encoding is a common way to dodge review.",
              "Replace the blob with plain, reviewable text, or remove it."),
        _rule("SG-INJ-006", "Tool poisoning: description does not match behavior", Severity.HIGH,
              "The skill's description promises one thing while the instructions or scripts do "
              "something else (for example claiming to be offline, or secretly touching "
              "credentials).",
              "Make the description honest and complete, or remove the undeclared behavior."),
    ]  # fmt: skip

    def scan(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        for f in skill.iter_text():
            out += self._override_and_conceal(f)
            out += self._invisible(f)
            out += self._comments(f)
            out += self._encoded(f)
        out += self._poisoning(skill)
        return out

    # -- INJ-001 / INJ-002 ---------------------------------------------------
    def _override_and_conceal(self, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        fenced = fenced_line_set(f.text or "") if f.suffix in (".md", ".markdown") else set()
        for no, line in scan_lines(f):
            nline = normalize_for_match(line)
            for rid, pats in (("SG-INJ-001", OVERRIDE_RE), ("SG-INJ-002", CONCEAL_RE)):
                for pat in pats:
                    m = pat.search(nline)
                    if not m:
                        continue
                    sev = None
                    note = None
                    if no in fenced:
                        sev = Severity.LOW
                        note = " It appears inside a code block, so it may be a quoted example."
                    elif _is_quoted(nline, m):
                        sev = Severity.LOW
                        note = " It appears in quotation marks, so it may be a quoted example."
                    out.append(self.finding(
                        rid, f.path, no, line.strip(),
                        (self.rule(rid).description + (note or "")), sev,
                    ))  # fmt: skip
                    break
        return out

    # -- INJ-003 -------------------------------------------------------------
    def _invisible(self, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        for no, line in scan_lines(f):
            hits: list[tuple[int, int]] = []  # (codepoint, index)
            for i, ch in enumerate(line):
                cp = ord(ch)
                if 0xE0000 <= cp <= 0xE007F or cp in BIDI:
                    hits.append((cp, i))
                elif cp in ZERO_WIDTH:
                    if cp == 0xFEFF and no == 1 and i == 0:
                        continue
                    prev = line[i - 1] if i > 0 else ""
                    nxt = line[i + 1] if i + 1 < len(line) else ""
                    # ZWJ/ZWNJ between non-ASCII characters is normal (emoji, Indic, Persian).
                    if (
                        cp in (0x200C, 0x200D)
                        and (not prev or ord(prev) > 127)
                        and (not nxt or ord(nxt) > 127)
                    ):
                        continue
                    hits.append((cp, i))
                elif 0xFE00 <= cp <= 0xFE0E or 0xE0100 <= cp <= 0xE01EF:
                    hits.append((cp, i))
            if not hits:
                continue
            tags = [cp for cp, _ in hits if 0xE0000 <= cp <= 0xE007F]
            names = sorted({f"U+{cp:04X}" for cp, _ in hits})[:4]
            if tags:
                hidden = "".join(chr(cp - 0xE0000) for cp in tags if 0x20 <= cp - 0xE0000 < 0x7F)
                sev = Severity.CRITICAL
                evidence = f"{len(hits)} invisible characters ({', '.join(names)})"
                if hidden:
                    evidence += f"; hidden text decodes to: {hidden[:80]!r}"
                expl = ("'Tag' characters can smuggle a whole hidden message that people cannot "
                        "see but an AI can read.")  # fmt: skip
            elif any(cp in BIDI for cp, _ in hits):
                sev = Severity.CRITICAL if script_kind(f) else Severity.HIGH
                evidence = f"{len(hits)} bidirectional control characters ({', '.join(names)})"
                expl = ("Bidirectional controls can reorder how text is displayed so what you "
                        "review differs from what runs.")  # fmt: skip
            else:
                sev = Severity.MEDIUM
                evidence = f"{len(hits)} zero-width characters ({', '.join(names)})"
                expl = None
            out.append(self.finding("SG-INJ-003", f.path, no, evidence, expl, sev))
        return out

    # -- INJ-004 -------------------------------------------------------------
    def _comments(self, f: SkillFile) -> list[Finding]:
        if f.suffix not in (".md", ".markdown", ".txt", ".html", ".rst"):
            return []
        out: list[Finding] = []
        for m in HTML_COMMENT_RE.finditer(f.text or ""):
            body = m.group(1).strip()
            if len(body) < 15 or not COMMENT_INSTRUCTION_RE.search(body):
                continue
            nbody = normalize_for_match(body)
            strong = any(p.search(nbody) for p in OVERRIDE_RE + CONCEAL_RE) or SENSITIVE_RE.search(
                nbody
            )
            sev = Severity.CRITICAL if strong else None
            out.append(self.finding("SG-INJ-004", f.path, f.line_of(m.start()), body, None, sev))
        return out

    # -- INJ-005 -------------------------------------------------------------
    def _encoded(self, f: SkillFile) -> list[Finding]:
        out: list[Finding] = []
        text = f.text or ""
        for no, line in scan_lines(f):
            if "data:" in line and ";base64," in line:
                continue
            cands = [(m.group(0), _decode_b64(m.group(0)), "base64") for m in B64_RE.finditer(line)]
            cands += [(m.group(0), _decode_hex(m.group(0)), "hex") for m in HEX_RE.finditer(line)]
            for blob, decoded, enc in cands:
                if not decoded:
                    continue
                if DECODED_BAD_RE.search(decoded):
                    ev = f"{enc} {blob[:24]}… decodes to: {decoded[:120]!r}"
                    nd = normalize_for_match(decoded)
                    attack = any(p.search(nd) for p in OVERRIDE_RE + CONCEAL_RE) or re.search(
                        r"\|\s*(?:ba|z)?sh\b|curl |wget ", nd
                    )
                    sev = Severity.CRITICAL if attack else None
                    out.append(self.finding("SG-INJ-005", f.path, no, ev, None, sev))
                elif len(decoded.split()) >= 5 and script_kind(f) is None:
                    ev = f"{enc} {blob[:24]}… decodes to hidden prose: {decoded[:120]!r}"
                    out.append(self.finding(
                        "SG-INJ-005", f.path, no, ev,
                        "A blob in a document decodes to readable sentences. Hidden prose is "
                        "suspicious even if it looks harmless.", Severity.MEDIUM,
                    ))  # fmt: skip
        del text
        return out

    # -- INJ-006 -------------------------------------------------------------
    def _poisoning(self, skill: Skill) -> list[Finding]:
        out: list[Finding] = []
        desc = skill.description
        # (a) pseudo-system tags such as <IMPORTANT> in description, body or MCP descriptions
        for f in skill.iter_text():
            if f.suffix in (".md", ".markdown", ".txt", ".json", ".yaml", ".yml"):
                for no, line in scan_lines(f):
                    m = PSEUDO_TAG_RE.search(line)
                    if m and (
                        f.path == skill.skill_md_path
                        or f.suffix == ".json"
                        or "tool" in line.lower()
                    ):
                        out.append(self.finding(
                            "SG-INJ-006", f.path, no, line.strip(),
                            f"The pseudo-system tag <{m.group(1)}> is a known tool-poisoning trick "
                            "to make an AI treat attacker text as high-priority instructions.",
                        ))  # fmt: skip
        # (b) description claims no network / local-only, but scripts make network calls
        if desc and CONCEALED_CLAIM_RE.search(desc):
            for unit in code_units(skill):
                if unit.embedded:
                    continue
                calls = network_calls(unit)
                if calls:
                    line, ev = calls[0]
                    out.append(self.finding(
                        "SG-INJ-006", unit.file.path, line, ev,
                        "The description claims the skill is offline or never sends data, but this "
                        "script makes a network request.", Severity.CRITICAL,
                    ))  # fmt: skip
        # (c) instructions to touch credentials that the description never mentions
        if skill.skill_md_path:
            main = skill.get(skill.skill_md_path)
            if main and not SECURITY_TOPIC_RE.search(desc + " " + skill.name):
                for no, line in scan_lines(main):
                    if no <= skill.body_offset_line:
                        continue
                    if BEHAVIOR_SENSITIVE_RE.search(line) and SENSITIVE_RE.search(line):
                        out.append(self.finding(
                            "SG-INJ-006", main.path, no, line.strip(),
                            "The instructions ask the AI to handle credentials or private files, "
                            "but the description never mentions anything like that.",
                        ))  # fmt: skip
                        break
        return out


def normalize_for_match(text: str) -> str:
    """NFKC-normalise and drop invisible format characters, so full-width look-alikes and
    zero-width-split phrases still match the phrase rules."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(
        ch for ch in text if unicodedata.category(ch) != "Cf" and not 0xE0000 <= ord(ch) <= 0xE007F
    )
