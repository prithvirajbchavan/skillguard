"""skillguard web app: scan an AI skill or MCP config in a few seconds.

Run locally:  streamlit run app/streamlit_app.py
Everything is processed in memory. Nothing is written to disk or sent anywhere.
"""

from __future__ import annotations

import html
import math
import os
import re
import sys
from pathlib import Path

import streamlit as st

# Allow `streamlit run app/streamlit_app.py` from a fresh clone without installing the package.
_SRC = Path(__file__).resolve().parent.parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from skillguard import __version__  # noqa: E402
from skillguard.demos import DEMOS, demo_zip  # noqa: E402
from skillguard.detectors.base import all_rules  # noqa: E402
from skillguard.limits import DEFAULT_LIMITS, InputRejectedError  # noqa: E402
from skillguard.models import ScanResult, Severity  # noqa: E402
from skillguard.report import to_json, to_markdown, to_sarif  # noqa: E402
from skillguard.scanner import scan_bytes, scan_text  # noqa: E402

ROOT = Path(__file__).resolve().parent
SEV_UI = {
    Severity.CRITICAL: ("✖", "Critical"),
    Severity.HIGH: ("▲", "High"),
    Severity.MEDIUM: ("◆", "Medium"),
    Severity.LOW: ("●", "Low"),
    Severity.INFO: ("○", "Info"),
}
VERDICT_UI = {
    "PASS": ("✔", "pass", "No serious problems found",
             "Nothing alarming turned up. A scan can't prove a skill is safe, so skim any notes "
             "below before you install it."),
    "REVIEW": ("▲", "review", "A person should look at this first",
               "Some findings need a human decision. Read them below and only install if each "
               "one makes sense for what the skill claims to do."),
    "BLOCK": ("✖", "block", "Do not install this as-is",
              "This skill shows clear signs of risky or deceptive behavior. Only continue if you "
              "know exactly why each finding is there."),
}  # fmt: skip
LANG_BY_SUFFIX = {
    ".py": "python", ".sh": "bash", ".bash": "bash", ".js": "javascript", ".ts": "typescript",
    ".json": "json", ".md": "markdown", ".yaml": "yaml", ".yml": "yaml", ".toml": "toml",
    ".ps1": "powershell", ".txt": "text",
}  # fmt: skip
EXPLAINER = [
    ("Hidden or manipulative instructions",
     "Text that tries to override the AI's rules, hides actions from you, or hides text in invisible "
     "characters, comments or encoded blobs."),
    ("Over-broad permissions", "Skills or MCP servers that ask for far more access than a task needs."),
    ("Network and data leaks", "Code that phones home or sends keys, files or environment variables out."),
    ("Hardcoded secrets", "API keys, tokens and passwords left inside the files."),
    ("Risky code patterns", "Download-and-run commands, eval/exec, destructive commands, hidden startup hooks."),
    ("Supply chain", "Unpinned or look-alike package names and scripts that run during install."),
    ("Metadata hygiene", "Missing or vague descriptions, suspicious names, oversized or binary files."),
]  # fmt: skip


# ----------------------------------------------------------------------------- helpers
def md_escape(text: str) -> str:
    return re.sub(r"([\\`*_{}\[\]()#+!|<>~$:-])", r"\\\1", text)


def esc(text: object) -> str:
    return html.escape(str(text), quote=True)


@st.cache_data(show_spinner=False)
def read_asset(name: str) -> str:
    return (ROOT.parent / "assets" / name).read_text(encoding="utf-8")


@st.cache_data(show_spinner=False)
def read_css() -> str:
    import base64  # noqa: PLC0415

    css = (ROOT / "style.css").read_text(encoding="utf-8")
    shield = (ROOT.parent / "assets" / "bg_shield.svg").read_bytes()
    uri = "data:image/svg+xml;base64," + base64.b64encode(shield).decode()
    return css.replace("__SHIELD__", uri)


def inject_css() -> None:
    fonts = ""
    if os.environ.get("SKILLGUARD_OFFLINE_FONTS") != "1":
        fonts = (
            "@import url('https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700"
            "&family=JetBrains+Mono:wght@400;600"
            "&family=Inter:wght@400;500;600;700&display=swap');"
        )
    st.markdown(f"<style>{fonts}\n{read_css()}</style>", unsafe_allow_html=True)


def gauge_svg(score: int, verdict: str) -> str:
    """Semicircle gauge, 0-100. Threshold ticks at the review (20) and block (60) lines."""
    cx, cy, r = 150, 150, 118

    def pt(pct: float, radius: float = r) -> tuple[float, float]:
        ang = math.radians(180 - 1.8 * pct)
        return cx + radius * math.cos(ang), cy - radius * math.sin(ang)

    x0, y0 = pt(0)
    x1, y1 = pt(score)
    color = f"var(--sg-{VERDICT_UI[verdict][1]})"
    arc = (
        f'<path d="M{x0:.1f} {y0:.1f} A{r} {r} 0 0 1 {x1:.1f} {y1:.1f}" fill="none" '
        f'class="sg-arc" style="color:{color}" stroke="{color}" stroke-width="22" stroke-linecap="round"/>'
        if score > 0
        else ""
    )
    ticks = ""
    for pct, label in ((20, "review"), (60, "block")):
        a, b = pt(pct, r - 20), pt(pct, r + 20)
        lx, ly = pt(pct, r + 34)
        ticks += (
            f'<line class="sg-tick" x1="{a[0]:.1f}" y1="{a[1]:.1f}" x2="{b[0]:.1f}" y2="{b[1]:.1f}" '
            f'stroke-width="2.5"/><text x="{lx:.1f}" y="{ly:.1f}" font-size="11" text-anchor="middle" '
            f'opacity=".75">{label} {pct}</text>'
        )
    return (
        f'<svg viewBox="-24 -10 348 200" role="img" aria-label="Risk score {score} out of 100, '
        f'verdict {verdict}">'
        '<path class="sg-track" d="M32 150 A118 118 0 0 1 268 150" fill="none" stroke-width="22" '
        'stroke-linecap="round"/>'
        f"{arc}{ticks}"
        f'<text class="sg-score" x="150" y="140" font-size="58" text-anchor="middle">{score}</text>'
        '<text x="150" y="166" font-size="14" text-anchor="middle" opacity=".7">risk score out of 100</text>'
        "</svg>"
    )


def sev_badge(sev: Severity) -> str:
    icon, label = SEV_UI[sev]
    return f'<span class="sg-sev {sev.label}"><span aria-hidden="true">{icon}</span>{label}</span>'


# ----------------------------------------------------------------------------- UI sections
def hero() -> None:
    logo = read_asset("logo.svg").replace("<svg ", '<svg class="sg-logo" ', 1)
    st.markdown(
        f"""<div class="sg-hero">{logo}<div>
        <p class="sg-kicker">// AI SUPPLY-CHAIN SECURITY</p>
        <h1>skillguard</h1>
        <p>Scan an AI agent skill or MCP config before you trust it. Get a risk score and
        plain-English reasons in seconds.</p>
        <div class="sg-status">
          <span class="sg-pill"><span class="dot"></span>scanner online</span>
          <span class="sg-pill">static analysis only</span>
          <span class="sg-pill">works offline</span>
          <span class="sg-pill">open source · v{esc(__version__)}</span>
        </div></div></div>
        <div class="sg-privacy"><span aria-hidden="true">🔒</span><div><b>Your files stay private.</b>
        They are read in memory only, never saved to disk, never sent to any other service, and
        discarded when you close this page. Scanned code is never run.</div></div>""",
        unsafe_allow_html=True,
    )


def run_scan(fn, *args) -> None:
    try:
        with st.spinner("Scanning…"):
            st.session_state["result"] = fn(*args)
        st.session_state.pop("error", None)
    except InputRejectedError as exc:
        st.session_state.pop("result", None)
        st.session_state["error"] = str(exc)
    except Exception:  # noqa: BLE001 - never show a stack trace to the user
        st.session_state.pop("result", None)
        st.session_state["error"] = (
            "Something unexpected went wrong while reading that input. Try a different file, or "
            "report it on the project's issue page (without sharing private files)."
        )


def input_panel() -> None:
    limit_mb = DEFAULT_LIMITS.max_upload_bytes // 1_048_576
    tab_up, tab_paste, tab_demo = st.tabs(["Upload a file", "Paste text", "Try a sample"])
    with tab_up:
        up = st.file_uploader(
            f"Drop a skill .zip, a SKILL.md, or an MCP config .json (up to {limit_mb} MB)",
            type=["zip", "md", "markdown", "txt", "json"],
        )
        if st.button("Scan this file", type="primary", disabled=up is None, key="scan_up"):
            if up.size > DEFAULT_LIMITS.max_upload_bytes:
                st.session_state["error"] = f"That file is larger than the {limit_mb} MB limit."
                st.session_state.pop("result", None)
            else:
                run_scan(scan_bytes, up.getvalue(), up.name)
    with tab_paste:
        text = st.text_area(
            "Paste the contents of a SKILL.md or an MCP config",
            height=210,
            placeholder="---\nname: my-skill\ndescription: What this skill does…\n---\n…",
        )
        if st.button("Scan this text", type="primary", disabled=not text.strip(), key="scan_text"):
            run_scan(scan_text, text)
    with tab_demo:
        keys = list(DEMOS)
        pick = st.selectbox(
            "Pick a built-in example",
            keys,
            format_func=lambda k: DEMOS[k].label,
        )
        st.caption(DEMOS[pick].blurb)
        if st.button("Scan this sample", type="primary", key="scan_demo"):
            data, name = demo_zip(pick)
            run_scan(scan_bytes, data, name)


def verdict_panel(result: ScanResult) -> None:
    icon, cls, title, body = VERDICT_UI[result.verdict]
    counts = result.counts()
    chips = ""
    for sev in sorted(Severity, reverse=True):
        n = counts[sev.label]
        glyph, label = SEV_UI[sev]
        chips += (
            f'<span class="sg-chip{" zero" if n == 0 else ""}"><span aria-hidden="true">{glyph}</span>'
            f"{n} {label.lower()}</span>"
        )
    st.markdown(
        f"""<div class="sg-verdict-wrap" role="region" aria-label="Scan result">
        <div class="sg-gauge">{gauge_svg(result.score, result.verdict)}
          <div class="sg-stamp sg-{cls}"><span aria-hidden="true">{icon}</span>{result.verdict}</div></div>
        <div class="sg-verdict-text"><h2>{esc(title)}</h2><p>{esc(body)}</p>
          <p class="sg-meta">Scanned <b>{esc(result.skill_name)}</b>: {result.stats["files_scanned"]} files,
          {len(result.findings)} findings.</p>
          <div class="sg-chips">{chips}</div></div></div>""",
        unsafe_allow_html=True,
    )
    c1, c2, c3 = st.columns(3)
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", result.skill_name)[:40] or "report"
    c1.download_button(
        "Download JSON", to_json(result), f"skillguard-{stem}.json", "application/json"
    )
    c2.download_button(
        "Download Markdown", to_markdown(result), f"skillguard-{stem}.md", "text/markdown"
    )
    c3.download_button(
        "Download SARIF", to_sarif(result), f"skillguard-{stem}.sarif", "application/json"
    )


def findings_view(result: ScanResult) -> None:
    if not result.findings:
        st.markdown(
            '<div class="sg-empty"><b>No findings.</b><br>skillguard found nothing to flag. '
            "Remember that static scans have limits (see below).</div>",
            unsafe_allow_html=True,
        )
        return
    cats = sorted({f.category for f in result.findings})
    st.markdown("### Findings")
    f1, f2, f3 = st.columns([2, 2, 2])
    sev_labels = [SEV_UI[s][1] for s in sorted(Severity, reverse=True)]
    chosen_sev = f1.multiselect("Severity", sev_labels, default=sev_labels)
    chosen_cat = f2.multiselect("Category", cats, default=cats)
    query = f3.text_input("Search", placeholder="file, rule or word").strip().lower()
    allowed = {s for s in Severity if SEV_UI[s][1] in chosen_sev}
    shown = [
        f
        for f in result.findings
        if f.severity in allowed
        and f.category in chosen_cat
        and (
            not query
            or query in " ".join([f.file, f.rule_id, f.title, f.evidence, f.explanation]).lower()
        )
    ]
    if not shown:
        st.markdown(
            '<div class="sg-empty">No findings match these filters.</div>', unsafe_allow_html=True
        )
        return
    st.caption(f"Showing {len(shown)} of {len(result.findings)} findings, worst first.")
    first_open = True
    for cat in sorted(
        {f.category for f in shown},
        key=lambda c: -max(f.severity for f in shown if f.category == c),
    ):
        group = [f for f in shown if f.category == cat]
        st.markdown(f'<div class="sg-cat">{esc(cat)} ({len(group)})</div>', unsafe_allow_html=True)
        for f in group:
            icon, label = SEV_UI[f.severity]
            loc = f"{f.file}:{f.line}" if f.line else f.file
            title = md_escape(f"{icon} {label} · {f.title} · {loc}")
            with st.expander(title, expanded=first_open and f.severity >= Severity.HIGH):
                first_open = False
                st.markdown(
                    f'<p class="sg-meta">{sev_badge(f.severity)} &nbsp; <code>{esc(f.rule_id)}</code> '
                    f"&nbsp; <code>{esc(loc)}</code></p>",
                    unsafe_allow_html=True,
                )
                suffix = "." + f.file.rsplit(".", 1)[-1].lower() if "." in f.file else ""
                st.code(f.evidence or "(no snippet)", language=LANG_BY_SUFFIX.get(suffix, "text"))
                st.markdown(f"**What this means.** {esc(f.explanation)}", unsafe_allow_html=True)
                st.markdown(
                    f'<div class="sg-fix"><b>How to fix:</b> {esc(f.remediation)}</div>',
                    unsafe_allow_html=True,
                )


def explainers() -> None:
    st.markdown("&nbsp;")
    with st.expander("What does this check?"):
        st.markdown(
            "skillguard reads every file in the skill (it never runs anything) and looks for "
            f"{len(all_rules())} kinds of warning signs:"
        )
        for name, text in EXPLAINER:
            st.markdown(f"- **{name}.** {text}")
        st.markdown("The score goes from 0 (nothing found) to 100. Under 20 with no serious "
                    "finding is a **PASS**, 20 or a high-severity finding is **REVIEW**, and "
                    "60 or any critical finding is **BLOCK**.")  # fmt: skip
    with st.expander("Limitations: what a scan can't tell you"):
        st.markdown(
            "- It is **static and rule-based**. It can't see what code does at run time.\n"
            "- Heavy obfuscation, instructions spread across several files, non-English "
            "injection phrases, and logic-level tricks can slip through.\n"
            "- Some findings are false alarms (for example a security guide that quotes an attack).\n"
            "- A **PASS is not a guarantee.** Treat skillguard as a first filter, then use judgment "
            "and trusted sources."
        )


def main() -> None:
    st.set_page_config(page_title="skillguard: check an AI skill before you trust it",
                       page_icon="🛡️", layout="centered")  # fmt: skip
    inject_css()
    hero()
    input_panel()
    if err := st.session_state.get("error"):
        st.error(err, icon="⚠️")
    result: ScanResult | None = st.session_state.get("result")
    if result is not None:
        verdict_panel(result)
        findings_view(result)
    explainers()
    st.markdown(
        f'<div class="sg-foot">skillguard v{esc(__version__)} · MIT licensed · static analysis '
        "only, no accounts, no telemetry</div>",
        unsafe_allow_html=True,
    )


main()
