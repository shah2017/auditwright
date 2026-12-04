# CI integration

## GitHub Actions

```yaml
name: Security audit
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write   # for SARIF upload
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
          fetch-depth: 0      # only needed with --history
      - uses: shah2017/auditwright@v0.1.0
        with:
          fail-on: high
          args: --history --baseline .auditwright-baseline.json
```

The action installs exactly the release you reference, runs `auditwright scan`, uploads SARIF to code
scanning, attaches the report directory as an artifact and writes the Markdown summary to the job page.

| Input | Default | |
|---|---|---|
| `path` | `.` | Directory to scan |
| `fail-on` | `high` | Severity that fails the job |
| `formats` | `sarif,html,md,junit,json` | Report formats |
| `output` | `auditwright-report` | Report directory |
| `args` | | Extra `scan` arguments |
| `upload-sarif` | `true` | Upload to code scanning |
| `upload-artifact` | `true` | Upload the report directory |
| `version` | the action's ref | Git ref to install |

Output: `exit-code`.

## pre-commit

```yaml
repos:
  - repo: https://github.com/shah2017/auditwright
    rev: v0.1.0
    hooks:
      - id: auditwright          # full offline audit, fails on high/critical
      - id: auditwright-secrets  # fast secrets-only check
```

## GitLab CI

```yaml
auditwright:
  image: python:3.13-slim
  script:
    - pip install auditwright
    - auditwright scan -f junit,html,sarif -o auditwright-report --fail-on high
  artifacts:
    when: always
    paths: [auditwright-report/]
    reports:
      junit: auditwright-report/auditwright.junit.xml
```

## Adopting on an existing codebase

```bash
auditwright baseline                     # writes .auditwright-baseline.json; commit it
auditwright scan --baseline .auditwright-baseline.json --fail-on high
```

Only new findings fail the build. Regenerate the baseline after you fix old findings to lock in progress.
