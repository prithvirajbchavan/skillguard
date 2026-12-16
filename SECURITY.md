# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems in skillguard itself. Use GitHub's private reporting instead: **Security → Report a vulnerability** on this repository. Include what you found, how to reproduce it, and the version (`skillguard --version`). You can expect an acknowledgement within a few days.

Examples of in-scope problems:

- a crafted skill, zip or config that makes skillguard **execute code**, write outside its temp area, read files it was not given, or crash/hang indefinitely (zip-slip, symlink, zip-bomb or regex-DoS bypasses);
- the web app leaking one user's upload to another, or storing uploads;
- any code path that makes a network call during a scan.

Out of scope: skillguard *missing* a malicious skill (a false negative). That is expected of a static scanner. Please report it as a normal issue or pull request with an inert sample; see [CONTRIBUTING.md](CONTRIBUTING.md) and the limitations in the README.

## Design guarantees

- The scanner **only reads text**. It never imports, executes, evaluates or installs anything it scans. Python files are parsed with `ast.parse` and "constant folding" simulates only a tiny whitelist of pure string operations.
- Archives are checked for absolute paths, `..` components, symlinks, encryption, file-count, per-file size, total size and compression-ratio limits before and while reading (see `src/skillguard/limits.py`).
- Folders are walked without following symlinks.
- The web app keeps uploads in memory only and never writes them to disk.
- No telemetry, no accounts, no scanner network access.

## Samples are inert

Everything under `samples/malicious/` and `samples/known-evasions/` is a defensive test fixture: reserved domains (`example.invalid`), fake keys, guarded scripts, and no working exploit code. Pull requests that add real malware, real credentials or live endpoints will be closed.

## Supported versions

Only the latest release receives fixes.
