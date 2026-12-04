# Threat model

Auditwright's job is to read code written by someone else, sometimes an attacker. This page describes
how it protects the person running it.

## Assets

The operator's machine and CI runner, their credentials, the confidentiality of findings (which describe
weaknesses), and the integrity of the report.

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| A scanned repository executes code during a scan | `scan` only reads files. Python is parsed with `ast`, never imported. TOML and JSON use data-only parsers. Tests run only through `auditwright test` or `--run-tests`. |
| A repository makes git run commands (`diff.*.textconv`, external diff, pager, fsmonitor) | History scans pass `--no-ext-diff --no-textconv`, `core.pager=cat`, `core.fsmonitor=false`, an empty `diff.external` and `protocol.allow=never`. |
| Denial of service through crafted files | Files over 2 MB and binaries are skipped; lines over 4,000 characters skip pattern rules; regexes avoid nested quantifiers and run per line; file count is capped; symlinks are never followed. |
| Malicious content in the HTML report | All scanned text is HTML-escaped; no JavaScript; strict CSP with a hash-pinned stylesheet and `default-src 'none'`; no external resources; `referrer` disabled. |
| Terminal escape injection | Text printed to the terminal has control characters rendered as `\xNN`. |
| Spreadsheet formula injection | CSV cells starting with `= + - @` are prefixed with `'`. |
| Secret disclosure through reports | Secret values are redacted to a few characters; exposed-file evidence from the pen test is masked; reports show the project name rather than local paths. |
| Network abuse | Only `api.osv.dev` is contacted during scans, over verified TLS with time-outs, size caps and no redirects. `--offline` disables it. |
| Pen test causing harm or leaving scope | Explicit `--i-am-authorized`; one origin; no redirects followed; bounded request count with delays; read-only requests. |
| Network scan leaving scope or causing harm | Explicit `--i-am-authorized`; private, loopback and link-local addresses only unless `--allow-public`; host cap; bounded parallelism and time-outs; read-only handshakes only (no password guessing, no writes, no exploits). |
| Generated tests causing side effects | Functions that write, delete, execute or use the network (directly or through project calls) are never called; entry points and decorated handlers are skipped. |
| Supply-chain compromise of Auditwright | Zero runtime dependencies; CI actions pinned by commit SHA; releases built in CI and published with PyPI Trusted Publishing; Dependabot; OpenSSF Scorecard. |

## Out of scope

`auditwright test` deliberately runs the project's own test suite, which is arbitrary code. Run it only
on projects you trust, or inside a disposable container.
