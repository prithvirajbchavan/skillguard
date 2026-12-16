"""Safe loading of untrusted input.

The loader only *reads bytes and decodes text*. It never imports, executes or
evaluates anything it finds. Directories, zip files, single SKILL.md files, MCP
config JSON and pasted text are all normalised into a :class:`Skill`.
"""

from __future__ import annotations

import io
import json
import os
import re
import stat
import zipfile
from pathlib import PurePosixPath
from typing import Any

import yaml

from .limits import DEFAULT_LIMITS, InputRejectedError, Limits
from .models import LoadNote, McpServer, Skill, SkillFile

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache"}
FRONTMATTER_RE = re.compile(r"\A\ufeff?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)
MCP_KEYS = ("mcpServers", "servers", "mcp_servers")


# --------------------------------------------------------------------------- helpers
def _decode(data: bytes) -> tuple[str | None, bool]:
    """Return (text, is_binary). Binary means NUL bytes or mostly undecodable."""
    if b"\x00" in data[:8192]:
        return None, True
    try:
        return data.decode("utf-8"), False
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
        bad = text.count("\ufffd")
        if data and bad / max(len(text), 1) > 0.05:
            return None, True
        return text, False


def _clean_path(raw: str, limits: Limits) -> str:
    """Normalise a relative path and reject traversal (zip-slip)."""
    p = raw.replace("\\", "/")
    if len(p) > limits.max_path_length:
        raise InputRejectedError("A file path inside the archive is unreasonably long.")
    pp = PurePosixPath(p)
    if pp.is_absolute() or re.match(r"^[A-Za-z]:", p) or ".." in pp.parts:
        raise InputRejectedError(
            f"Unsafe path in archive: {raw!r}. Archives with absolute or '..' paths are rejected."
        )
    return str(pp)


def _make_file(path: str, data: bytes, limits: Limits) -> SkillFile:
    text, binary = _decode(data)
    return SkillFile(path=path, size=len(data), text=text, is_binary=binary, head=data[:16])


def _parse_frontmatter(text: str) -> tuple[dict[str, Any], str | None, str, int]:
    """Return (frontmatter, error, body, body_start_line_offset)."""
    m = FRONTMATTER_RE.match(text)
    if not m:
        return {}, "no frontmatter block", text, 0
    raw = m.group(1)
    offset = text.count("\n", 0, m.end())
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        # Lenient line-based fallback so detectors still see values such as
        # `allowed-tools: *` (not valid YAML). The parse error is still reported.
        err = f"invalid YAML: {str(exc).splitlines()[0]}"
        return _lenient(raw), err, text[m.end() :], offset
    if not isinstance(data, dict):
        return {}, "frontmatter is not a key/value mapping", text[m.end() :], offset
    return data, None, text[m.end() :], offset


def _lenient(raw: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for line in raw.splitlines():
        m = re.match(r"^([A-Za-z_][\w-]*):[ \t]*(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2).strip().strip("'\"")
    return out


def _extract_mcp(path: str, text: str) -> list[McpServer]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    servers: list[McpServer] = []
    for key in MCP_KEYS:
        block = data.get(key)
        if isinstance(block, dict):
            for name, cfg in block.items():
                if isinstance(cfg, dict):
                    servers.append(McpServer(name=str(name), file=path, config=cfg))
    return servers


def _finalise(skill: Skill) -> Skill:
    """Locate SKILL.md, parse frontmatter, extract MCP servers."""
    candidates = [f for f in skill.files if f.name.lower() == "skill.md" and f.text is not None]
    candidates.sort(key=lambda f: f.path.count("/"))
    if skill.kind == "single_md" and not candidates and skill.files:
        candidates = [skill.files[0]]
    if candidates:
        main = candidates[0]
        skill.skill_md_path = main.path
        fm, err, body, offset = _parse_frontmatter(main.text or "")
        skill.frontmatter, skill.frontmatter_error = fm, err
        skill.body, skill.body_offset_line = body, offset
        if isinstance(fm.get("name"), str) and fm["name"].strip():
            skill.name = fm["name"].strip()[:100]
    elif skill.kind == "skill":
        skill.frontmatter_error = "no SKILL.md found"
    for f in skill.files:
        if f.suffix == ".json" and f.text:
            skill.mcp_servers.extend(_extract_mcp(f.path, f.text))
    return skill


def _strip_common_root(entries: list[tuple[str, bytes | None, int]]) -> str:
    tops = {e[0].split("/", 1)[0] for e in entries if "/" in e[0]}
    if len(tops) == 1 and all("/" in e[0] for e in entries):
        return next(iter(tops)) + "/"
    return ""


# --------------------------------------------------------------------------- zip
def load_zip_bytes(data: bytes, name: str = "upload.zip", limits: Limits = DEFAULT_LIMITS) -> Skill:
    if len(data) > limits.max_upload_bytes:
        raise InputRejectedError(
            f"This file is {len(data) / 1_048_576:.1f} MB; the limit is "
            f"{limits.max_upload_bytes // 1_048_576} MB."
        )
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise InputRejectedError("This doesn't look like a valid .zip file.") from exc
    skill = Skill(name=re.sub(r"\.zip$", "", name, flags=re.I) or "skill", kind="skill")
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > limits.max_files:
            raise InputRejectedError(
                f"The archive has {len(infos)} files; the limit is {limits.max_files}."
            )
        declared = sum(i.file_size for i in infos)
        if declared > limits.max_total_bytes:
            raise InputRejectedError(
                "The archive would expand to more than "
                f"{limits.max_total_bytes // 1_048_576} MB and was rejected."
            )
        entries: list[tuple[str, bytes | None, int]] = []
        total = 0
        for info in infos:
            path = _clean_path(info.filename, limits)
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                skill.notes.append(LoadNote(path, "symlink skipped (never followed)"))
                continue
            if info.flag_bits & 0x1:
                raise InputRejectedError("Encrypted archives can't be scanned.")
            if (
                info.compress_size > 0
                and info.file_size > 1_048_576
                and info.file_size / info.compress_size > limits.max_compression_ratio
            ):
                raise InputRejectedError(
                    "The archive has a suspicious compression ratio (possible zip bomb)."
                )
            if info.file_size > limits.max_file_bytes:
                entries.append((path, None, info.file_size))
                continue
            with zf.open(info) as fh:
                chunk = fh.read(limits.max_file_bytes + 1)
            if len(chunk) > limits.max_file_bytes:
                entries.append((path, None, len(chunk)))
                continue
            total += len(chunk)
            if total > limits.max_total_bytes:
                raise InputRejectedError("The archive expands beyond the total size limit.")
            entries.append((path, chunk, len(chunk)))
    root = _strip_common_root(entries)
    for path, chunk, size in entries:
        if root and path.startswith(root):
            path = path[len(root) :]
        if path.startswith("__MACOSX/") or path.endswith(".DS_Store"):
            continue
        if chunk is None:
            skill.files.append(SkillFile(path=path, size=size, oversized=True))
        else:
            skill.files.append(_make_file(path, chunk, limits))
    if not skill.files:
        raise InputRejectedError("The archive is empty.")
    return _finalise(skill)


# --------------------------------------------------------------------------- directory
def load_directory(path: str | os.PathLike[str], limits: Limits = DEFAULT_LIMITS) -> Skill:
    root = os.fspath(path)
    skill = Skill(name=os.path.basename(os.path.abspath(root)) or "skill", kind="skill")
    total = 0
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept = []
        for d in sorted(dirnames):
            full = os.path.join(dirpath, d)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if os.path.islink(full):
                skill.notes.append(LoadNote(rel, "symlinked directory skipped (never followed)"))
            elif d not in SKIP_DIRS:
                kept.append(d)
        dirnames[:] = kept
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if os.path.islink(full):
                skill.notes.append(LoadNote(rel, "symlink skipped (never followed)"))
                continue
            if not os.path.isfile(full):
                continue
            count += 1
            if count > limits.max_files:
                raise InputRejectedError(
                    f"The folder has more than {limits.max_files} files; the limit is "
                    f"{limits.max_files}."
                )
            size = os.path.getsize(full)
            if size > limits.max_file_bytes:
                skill.files.append(SkillFile(path=rel, size=size, oversized=True))
                continue
            total += size
            if total > limits.max_total_bytes:
                raise InputRejectedError("The folder is larger than the total size limit.")
            try:
                with open(full, "rb") as fh:
                    data = fh.read(limits.max_file_bytes + 1)
            except OSError as exc:
                skill.notes.append(LoadNote(rel, f"unreadable: {exc.strerror}"))
                continue
            skill.files.append(_make_file(rel, data, limits))
    if not skill.files:
        raise InputRejectedError("The folder is empty.")
    return _finalise(skill)


# --------------------------------------------------------------------------- single files
def load_text(text: str, name: str = "pasted", limits: Limits = DEFAULT_LIMITS) -> Skill:
    """Load pasted text. JSON that looks like an MCP config is treated as one."""
    data = text.encode("utf-8", errors="replace")
    if len(data) > limits.max_file_bytes:
        raise InputRejectedError(
            f"That text is larger than the {limits.max_file_bytes // 1_048_576} MB limit."
        )
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise InputRejectedError(f"That looks like JSON but isn't valid: {exc}") from exc
        return load_bytes(data, f"{name}.json", limits)
    return load_bytes(data, f"{name}.md", limits)


def load_bytes(data: bytes, filename: str, limits: Limits = DEFAULT_LIMITS) -> Skill:
    """Load an uploaded file by name: .zip, .md/.markdown/.txt, or .json."""
    lower = filename.lower()
    if lower.endswith(".zip") or data[:4] == b"PK\x03\x04":
        return load_zip_bytes(data, os.path.basename(filename), limits)
    if len(data) > limits.max_upload_bytes:
        raise InputRejectedError(
            f"This file is {len(data) / 1_048_576:.1f} MB; the limit is "
            f"{limits.max_upload_bytes // 1_048_576} MB."
        )
    if len(data) > limits.max_file_bytes:
        raise InputRejectedError(
            f"Single files must be under {limits.max_file_bytes // 1_048_576} MB."
        )
    base = os.path.basename(filename) or "input"
    text, binary = _decode(data)
    if binary or text is None:
        raise InputRejectedError("That file isn't text. Upload a .zip, .md or .json file.")
    if lower.endswith(".json"):
        try:
            json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise InputRejectedError(f"That JSON file is invalid: {exc}") from exc
        skill = Skill(name=base, kind="mcp_config", files=[SkillFile(base, len(data), text)])
        skill = _finalise(skill)
        if not skill.mcp_servers:
            skill.notes.append(LoadNote(base, "no MCP servers found (looked for 'mcpServers')"))
        return skill
    if lower.endswith((".md", ".markdown", ".txt")):
        skill = Skill(name=base, kind="single_md", files=[SkillFile(base, len(data), text)])
        return _finalise(skill)
    raise InputRejectedError("Unsupported file type. Upload a .zip, .md or .json file.")


def load(path: str | os.PathLike[str], limits: Limits = DEFAULT_LIMITS) -> Skill:
    """Load a path from disk: directory, .zip, .md or .json."""
    p = os.fspath(path)
    if not os.path.exists(p):
        raise InputRejectedError(f"Path not found: {p}")
    if os.path.islink(p):
        raise InputRejectedError("The path is a symlink; pass the real path instead.")
    if os.path.isdir(p):
        return load_directory(p, limits)
    size = os.path.getsize(p)
    if size > limits.max_upload_bytes:
        raise InputRejectedError(
            f"This file is {size / 1_048_576:.1f} MB; the limit is "
            f"{limits.max_upload_bytes // 1_048_576} MB."
        )
    with open(p, "rb") as fh:
        data = fh.read(limits.max_upload_bytes + 1)
    return load_bytes(data, os.path.basename(p), limits)


MCP_FILE_NAMES = {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json"}


def discover(root: str | os.PathLike[str], limits: Limits = DEFAULT_LIMITS) -> list[str]:
    """Find skill folders (containing SKILL.md) and MCP config files under ``root``.

    Symlinks are never followed. A found skill folder is not searched further.
    """
    base = os.fspath(root)
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        names = {f.lower(): f for f in filenames}
        if "skill.md" in names:
            found.append(dirpath)
            dirnames[:] = []
            continue
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))
        )
        for fn in sorted(filenames):
            low = fn.lower()
            full = os.path.join(dirpath, fn)
            if (low in MCP_FILE_NAMES or low.endswith(".mcp.json")) and not os.path.islink(full):
                found.append(full)
        if len(found) > limits.max_files:
            raise InputRejectedError(f"More than {limits.max_files} skills found; narrow the path.")
    return found
