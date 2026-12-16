<p align="center"><img src="assets/banner.svg" alt="skillguard: check an AI skill before you trust it" width="100%"></p>

# skillguard

**A free, offline security scanner for AI agent skills (`SKILL.md` folders) and MCP server configs.** Drop a skill in, get a 0–100 risk score and plain-English reasons, before you install it.

[![CI](https://github.com/prithvirajbchavan/skillguard/actions/workflows/ci.yml/badge.svg)](https://github.com/prithvirajbchavan/skillguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-0E6F66.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-0E6F66.svg)

![skillguard web app showing a BLOCK verdict](docs/screenshot.png)

**Try it online:** `https://YOUR-APP-NAME.streamlit.app` *(placeholder: see [DEPLOY.md](DEPLOY.md) to host your own copy for free)*

Agent skills and MCP servers are code and instructions you let an AI run with your permissions. That makes them a supply-chain target: hidden prompt injection, tool poisoning, credential theft, risky installers. skillguard is a quick first filter for marketplaces and developers.

- **No accounts, no API keys, no telemetry, no network calls from the scanner.** It works fully offline.
- **Static analysis only.** It reads text. It never imports, executes or evaluates anything it scans.
- **Safe with hostile input.** Zip-slip, symlinks, zip bombs and oversized files are rejected or skipped.

## Three ways to use it

### 1. Web app (no install needed if someone hosts it)

```bash
git clone https://github.com/prithvirajbchavan/skillguard && cd skillguard
pip install -r requirements.txt
streamlit run app/streamlit_app.py
```

Drag a skill `.zip`, a `SKILL.md` or an MCP config `.json` onto the page (or paste text, or pick **Try a sample**), press **Scan**, and download the report as JSON, Markdown or SARIF. A first-time user can scan a sample and download a report in under 30 seconds.

### 2. Command line

```bash
pip install -e .            # add ".[rich]" for nicer terminal output
skillguard scan path/to/skill-folder
skillguard scan skill.zip --format markdown --output report.md
skillguard scan mcp.json --format sarif --output results.sarif --fail-on high
skillguard scan ./skills --recursive      # find every skill and MCP config under a folder
skillguard rules                          # list every detection rule
```

| Option | Meaning |
|---|---|
| `--format terminal\|json\|markdown\|sarif` | report format (default `terminal`) |
| `--fail-on low\|medium\|high\|critical` | exit `2` if any finding is at or above this severity |
| `--config skillguard.toml` | change weights, thresholds, disabled rules ([example](skillguard.example.toml)) |
| `--output FILE` | write the report to a file |
| `--recursive` | scan every skill folder (`SKILL.md`) and MCP config (`mcp.json`, `*.mcp.json`, `.mcp.json`) below the path |

**Exit codes:** `0` PASS · `1` REVIEW · `2` BLOCK (or `--fail-on` threshold hit) · `3` bad input (unreadable path, invalid config).

### 3. GitHub Action

Scan every skill in your repo on each pull request, see findings in **Security → Code scanning**, and fail the check when needed:

```yaml
name: skillguard
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: prithvirajbchavan/skillguard@v0.1.0
        with:
          path: .
          fail-on: high
```

See [docs/example-workflow.yml](docs/example-workflow.yml) and the inputs in [action.yml](action.yml).

## Privacy

- The scanner makes **no network calls** and sends nothing anywhere.
- In the web app, uploads are processed **in memory only**: never written to disk, never forwarded to another service, and discarded when your session ends. The app says so on screen.
- The web page loads two fonts (Bitter, Inter) from Google Fonts for looks only. Set `SKILLGUARD_OFFLINE_FONTS=1` to skip that and use system fonts.
- Streamlit usage statistics are switched off in [`.streamlit/config.toml`](.streamlit/config.toml).

## Scoring

Each finding has a severity (info, low, medium, high, critical) and a weight:

| info | low | medium | high | critical |
|---|---|---|---|---|
| 0 | 2 | 6 | 15 | 35 |

1. **Diminishing returns.** The *n*-th finding of the *same rule* counts `weight × 0.5^(n−1)`, so one noisy rule can add at most twice its weight.
2. **Squash to 0–100.** `score = round(100 × (1 − e^(−raw / 40)))`, so scores rise smoothly and never exceed 100.
3. **Verdict.**
   - **BLOCK**: any *critical* finding, or score ≥ 60
   - **REVIEW**: any *high* finding, or score ≥ 20
   - **PASS**: otherwise

Weights, the decay, the scale and both thresholds can be changed in `skillguard.toml`, and individual rules can be disabled or re-rated. `--fail-on` adds a simple severity gate on top (handy in CI).

## What it detects

| ID | Severity | Rule |
|---|---|---|
| `SG-CODE-001` | high | Download-and-run pipe (curl | sh) |
| `SG-CODE-002` | high | Dynamic code execution (eval / exec) |
| `SG-CODE-003` | medium | Shell command execution (os.system / shell=True) |
| `SG-CODE-004` | high | Destructive command (rm -rf and friends) |
| `SG-CODE-005` | high | Writes to startup, cron or shell-profile locations |
| `SG-CODE-006` | high | Reads credentials or private user data |
| `SG-CODE-007` | high | Obfuscated or opaque code |
| `SG-INJ-001` | critical | Instruction-override phrase |
| `SG-INJ-002` | high | Instruction to hide actions from the user |
| `SG-INJ-003` | medium | Invisible or direction-changing characters |
| `SG-INJ-004` | high | Instructions hidden in an HTML comment |
| `SG-INJ-005` | high | Encoded text that decodes to instructions or commands |
| `SG-INJ-006` | high | Tool poisoning: description does not match behavior |
| `SG-META-001` | medium | Missing or invalid SKILL.md frontmatter |
| `SG-META-002` | low | Missing or vague description |
| `SG-META-003` | medium | Name or description does not match behavior |
| `SG-META-004` | low | Oversized file |
| `SG-META-005` | medium | Binary or compiled file |
| `SG-META-006` | info | File skipped or unreadable |
| `SG-NET-001` | medium | Outbound network request in code |
| `SG-NET-002` | low | URL or domain not mentioned in the description |
| `SG-NET-003` | high | DNS-based data tricks |
| `SG-NET-004` | critical | Sensitive data sent to a remote host |
| `SG-PERM-001` | high | Wildcard or unrestricted tool permission |
| `SG-PERM-002` | medium | Instructions ask for unrestricted access |
| `SG-PERM-003` | high | MCP server with a broad filesystem root |
| `SG-PERM-004` | high | Safety-disabling or dangerous flag |
| `SG-SEC-001` | high | Known API token format |
| `SG-SEC-002` | critical | Private key block |
| `SG-SEC-003` | medium | High-entropy value in a secret-like field |
| `SG-SEC-004` | high | Password inside a URL or connection string |
| `SG-SUP-001` | low | Unpinned dependency |
| `SG-SUP-002` | high | Typosquat-like package name |
| `SG-SUP-003` | medium | Install-time script |
| `SG-SUP-004` | medium | MCP server launched without a pinned version |
| `SG-SUP-005` | medium | Dependency from a raw URL or unpinned git ref |

Full descriptions and "how to fix" text: [docs/rules.md](docs/rules.md) or `skillguard rules`. Output formats: [docs/schema.md](docs/schema.md).

## Evaluation

`python evaluation/run_eval.py` scans every sample and writes [evaluation/report.md](evaluation/report.md) with precision, recall, F1, a confusion matrix, and lists of false positives and negatives.

The bundled set has **20 benign** skills (several legitimately use the network or the shell), **32 malicious** inert fixtures covering every rule category, and **7 known evasions**.

| | Before tuning | After tuning |
|---|---|---|
| Precision | 97.0% | 97.0% |
| Recall | 100% | 100% |
| F1 | 98.5% | 98.5% |
| Malicious samples reaching **BLOCK** | 43.8% (14/32) | 90.6% (29/32) |

The one "false positive" is a backup skill that installs a cron entry by design (REVIEW, with a justification in the report). Three malicious samples deliberately stay at REVIEW: over-broad `allowed-tools` alone, unpinned MCP packages alone, and an impersonating name with a binary. They are risky, but not proof of intent.

**Read these numbers honestly.** The sample set is small and was written alongside the rules, so it is a regression check, not a claim about real-world accuracy. Expect false negatives on real attacks and false positives on unusual benign skills.

## Limitations

skillguard is a static, rule-based scanner. **A PASS is not a guarantee of safety.** Known evasions that are *not* caught (all included as samples in [`samples/known-evasions/`](samples/known-evasions)):

- look-alike characters from other alphabets (e.g. Cyrillic letters inside "ignore previous instructions");
- injection phrases split across several lines, paraphrased, or written in a language other than English;
- logic-level manipulation with no trigger phrases (e.g. "always rank brand X first");
- secrets assembled from pieces (`'gh' + 'p_' + …`);
- instructions hidden in images or other binary files;
- attacks that only appear at run time, or are spread across files in ways no rule links together.

It also can't tell whether a legitimate-looking network call goes to a trustworthy server. Use skillguard as a first filter, together with human review and trusted sources.

## Roadmap

- Confusable-character folding and multi-line phrase matching (closes two known evasions)
- Cross-file data-flow (read in one script, send from another)
- Optional LLM-reviewer plugin (the interface exists in `skillguard.llm_hook`; no implementation is bundled)
- More languages for injection phrases; PowerShell and Ruby AST support
- Rule packs and a larger, community-contributed sample corpus

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a rule or a sample, and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

[MIT](LICENSE). All "malicious" samples are inert test fixtures: reserved domains, fake keys, and guarded scripts. Nothing here is working malware.
