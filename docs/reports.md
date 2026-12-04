# Reports

`auditwright full` (or `scan -f all`) writes six files into `auditwright-report/`.

## HTML dashboard (`auditwright.html`)

One self-contained file, designed to be read by engineers and handed to managers:

| Section | What it shows |
|---|---|
| Threat overview | Risk grade and score gauge, threat level (Critical, High, Elevated, Guarded, Clear), counts per severity, the "fix first" list |
| Attack surface | One status light per area: code, secrets, dependencies, supply chain, config/IaC, AI/LLM, hidden text, cryptography, live target |
| Standards coverage | Heatmaps for the OWASP Top 10 (2021) and the OWASP Top 10 for LLM Applications (2025), plus the top CWEs |
| Findings | Grouped by area, filterable by severity; each opens to the evidence line, tags, confidence and the fix |
| Dependencies | Inventory per ecosystem, vulnerable packages, advisories by severity, fixed versions |
| Cryptography | Post-quantum exposure and an inventory of algorithm families with locations |
| Tests | Pass/fail bars, failing tests with messages, coverage |
| Live target | Facts gathered by the pen test (TLS version, certificate expiry, server) |
| Project profile | Languages, frameworks, AI SDKs, CI, containers, IaC and which security controls exist |

Design and safety:

- Dark by default with a light theme switch; responsive from phones to wide screens; print-friendly.
- **No JavaScript.** Filters, theme switch and expanding findings are pure CSS.
- A strict Content-Security-Policy (`default-src 'none'`) allows only the report's own stylesheet by hash.
  There are no inline style attributes, so nothing needs `unsafe-inline`.
- Everything from the scanned project is HTML-escaped; secrets are redacted; the header shows the
  project name, not your local path.

## SARIF (`auditwright.sarif`)

SARIF 2.1.0 with one rule per finding type, `security-severity` scores for GitHub's severity mapping,
CWE and OWASP tags, and stable `partialFingerprints` so alerts track across commits. Findings without
a repository file (live pen test) are omitted from SARIF.

## JUnit (`auditwright.junit.xml`)

One test suite per area; each finding is a test case that fails when its severity is at or above
`--fail-on` (others are marked skipped). Executed test runs are included as their own suites. CI systems
that show test results (GitHub, GitLab, Jenkins, Azure DevOps) display findings without extra plugins.

## Markdown (`auditwright.md`)

A compact summary and findings table, ready for a pull-request comment or `$GITHUB_STEP_SUMMARY`.

## JSON (`auditwright.json`)

The complete report: findings (with `extra` data such as advisory IDs, CVSS and fixed versions),
dependency inventory, crypto inventory, test runs, pen-test facts, project inventory, score and counts.

## CSV (`auditwright.csv`)

One row per finding. Cells that start with `=`, `+`, `-`, `@` are prefixed with `'` so spreadsheets
never evaluate scanned content as formulas.
