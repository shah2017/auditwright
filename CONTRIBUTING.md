# Contributing

Thanks for helping make Auditwright better.

## Development setup

```bash
git clone https://github.com/shah2017/auditwright.git
cd auditwright
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Checks

All of these run in CI and must pass:

```bash
ruff check src tests
ruff format --check src tests
pytest
pip-audit
auditwright scan . --offline --exclude tests/ --fail-on high   # the tool scans itself
```

## Adding a rule

1. Pick the right analyzer: `rules/python_ast.py` (Python, taint-aware), `rules/patterns.py` (other
   languages), `rules/iac.py` (CI, containers, IaC), `secrets.py`, `rules/crypto.py` or `rules/unicode.py`.
2. Give it the next free ID in its family, a CWE, an OWASP mapping and a concrete fix.
3. Add a test that it fires on vulnerable code **and** one that it stays quiet on the safe equivalent.
4. Update `docs/rules.md` (`auditwright rules --format md` prints the table).

## Guidelines

- **Scanned projects are hostile input.** Escape everything for HTML, sanitise it for terminals,
  neutralise spreadsheet formulas, never execute project code outside `auditwright test`, and never
  let a scanned repository make git run commands.
- **Linear time.** Regular expressions run line by line and must not contain nested quantifiers.
  Add an adversarial-input test for new patterns.
- **Zero runtime dependencies** is a project rule. The supply chain is part of the threat model.
- **Low noise beats high recall.** A rule that cries wolf gets disabled. Prefer precise sources and
  sinks, and use the confidence field honestly.
- Write invisible or control characters in source as `chr(...)` expressions, never raw.

## Pull requests

1. Open an issue first for larger changes.
2. Keep PRs focused; update `CHANGELOG.md` and the docs.
3. Describe how you tested the change.

Report security issues privately, as described in [SECURITY.md](SECURITY.md).

By contributing you agree that your contributions are licensed under the Apache License 2.0.
