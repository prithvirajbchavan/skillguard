# Contributing to skillguard

Thanks for helping! Small, focused pull requests with tests are easiest to review.

## Setup

```bash
git clone https://github.com/prithvirajbchavan/skillguard && cd skillguard
python -m venv .venv && source .venv/bin/activate     # Python 3.11+
pip install -e ".[dev,web]"
pytest && ruff check . && ruff format --check .
python evaluation/run_eval.py
```

## Add or change a detection rule

1. Pick (or create) a module in `src/skillguard/detectors/`. A detector is a class with a list of `Rule`s and a `scan(skill)` method, registered with `@register`:

   ```python
   from skillguard.detectors.base import Detector, register
   from skillguard.models import Rule, Severity


   @register
   class MyDetector(Detector):
       rules = [
           Rule(
               "SG-XXX-001",
               "Short title",
               Severity.MEDIUM,
               "Category",
               "Plain-English explanation for beginners.",
               "How to fix it.",
           )
       ]

       def scan(self, skill):
           findings = []
           for f in skill.iter_text():
               for no, line in enumerate((f.text or "").splitlines(), start=1):
                   if "bad thing" in line:
                       findings.append(self.finding("SG-XXX-001", f.path, no, line))
           return findings
   ```

   New modules must be added to `_MODULES` in `detectors/__init__.py`.
2. **Never execute, import or `eval` scanned content.** Parse it (regex, `ast`, `json`, `yaml.safe_load`).
3. Write plain-English `description` and `remediation`: the web app shows them to beginners.
4. Add unit tests in `tests/` covering the hit, the near-miss that must *not* fire, and an evasion if you handled one.
5. Add at least one **benign** sample that is close to the pattern (to guard against false positives) and one **malicious** sample, then run `python evaluation/run_eval.py` and include the before/after numbers in your pull request.
6. Run `skillguard rules --markdown > docs/rules.md` and update the README rule table.

## Add samples

- Benign samples go in `samples/benign/<name>/` (a folder with `SKILL.md`) or as a single `.json`/`.md` file. They should look like real, honest skills.
- Malicious samples go in `samples/malicious/`; name them `<category>-<what>` where the category prefix is one of `inj`, `perm`, `net`, `sec`, `code`, `sup`, `meta` (the evaluation checks that the matching rule family fires).
- Attacks you cannot catch yet go in `samples/known-evasions/`.
- Samples must be **inert**: reserved domains only (`example.invalid`, `example.com`), obviously fake secrets (never a real key, even expired), scripts that `exit`/`raise SystemExit` first, and no working exploit code.

## Style

- Python 3.11+, typed, small functions, docstrings for public things. `ruff` enforces formatting and imports.
- Keep dependencies minimal (PyYAML at runtime; Streamlit only for the web app; `rich` optional).
- Commit messages: short imperative summary (`feat:`, `fix:`, `docs:`, `test:`, `tune:`).

## Code of conduct

Be kind and constructive. Assume good intent; critique code, not people.
