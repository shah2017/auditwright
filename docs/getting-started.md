# Getting started

## Install

```bash
pip install auditwright          # Python 3.11 or newer; no other dependencies
auditwright --version
auditwright doctor               # checks git and access to the vulnerability database
```

`pipx install auditwright` keeps it isolated from your projects.

## Your first audit

From the root of the project you want to check:

```bash
auditwright full
```

This writes `auditwright-report/` with the HTML dashboard and every machine format, and prints a
summary in the terminal. Open `auditwright-report/auditwright.html` in a browser.

Prefer a quick look in the terminal only?

```bash
auditwright scan                 # same analysis, terminal output, no files
auditwright scan --min-severity high
```

## Reading the results

- **Grade and score.** 100 is clean. Each finding costs points by severity and confidence, with
  diminishing returns per rule so one noisy rule cannot sink the grade. Any critical finding caps the
  score at 49 (grade F).
- **Fix first** lists the highest-severity findings. Start there.
- **Confidence** says how sure the rule is. `high` findings are almost always real; treat `low` ones as
  leads to review.
- Every finding has a **fix**. Dependency findings include the fixed versions and the advisory link.

## Going further

```bash
auditwright scan --history                 # also search git history for secrets
auditwright test                           # run the project's tests, with coverage for pytest
auditwright gen-tests                      # preview edge-case tests for untested functions
auditwright gen-tests --write              # write them to tests/generated/
auditwright pentest https://staging.example.com --i-am-authorized
```

## Making it part of the workflow

1. Run `auditwright baseline` once to accept the current state.
2. Add the GitHub Action or pre-commit hook (see [ci.md](ci.md)) with `--fail-on high`.
3. From then on only **new** findings fail a build, and the baseline shrinks as you fix old ones.
