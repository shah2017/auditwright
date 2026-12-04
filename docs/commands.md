# Command reference

Exit codes for every command: `0` clean, `1` findings at or above `--fail-on` (or failing tests),
`2` usage or runtime error.

## `auditwright scan [path]`

Static audit. Reads files only; never executes project code.

| Option | Meaning |
|---|---|
| `-f, --format` | `text`, `html`, `md`, `json`, `sarif`, `junit`, `csv` or `all`; comma separated or repeated. Default `text`. |
| `-o, --output DIR` | Directory for report files (default `auditwright-report`). |
| `--only LIST` / `--skip LIST` | Analyzers: `code`, `secrets`, `deps`, `config`, `unicode`, `crypto`. |
| `--offline` | Do not query the OSV vulnerability database. |
| `--history` | Also scan git history for secrets (`--history-commits N`, default 2000). |
| `--exclude PATH` | Path prefix or glob to skip; repeatable. `.gitignore` is honoured automatically. |
| `--include-ignored` | Also scan files that `.gitignore` excludes. |
| `--baseline FILE` | Report only findings that are not in the baseline. |
| `--config FILE` | Use this config instead of `./auditwright.json`. |
| `--fail-on SEVERITY` | Exit 1 at or above this severity (default from config, else `high`). |
| `--min-severity SEVERITY` | Lowest severity printed in the terminal (default `low`). |
| `--name NAME` | Project name shown in reports (default: the directory name). |
| `-q, --quiet` | No terminal report or progress. |

## `auditwright full [path]`

Everything `scan` does, writing **all** formats by default, plus a test-coverage-gap note for Python
projects. Extra options:

| Option | Meaning |
|---|---|
| `--run-tests` | Run the project's test suites (executes project code). `--test-timeout` seconds, default 900. |
| `--pentest URL --i-am-authorized` | Also pen-test a live origin you are allowed to test. `--delay`, `--max-requests`. |

## `auditwright test [path]`

Detects and runs pytest (with branch coverage when `coverage` is installed in the project's environment),
unittest, Jest, Vitest, `npm test`, `go test` and `cargo test`. Uses the project's `.venv` or `venv`
interpreter when present. `--framework`, `--timeout`, `--no-coverage`, `-f`, `-o`.

## `auditwright gen-tests [path]`

Finds public Python functions that no test mentions and generates edge-case and security tests for them.
Preview by default; `--write` creates files in `--out` (default `tests/generated`); `--force` overwrites;
`--timeout` sets the per-call limit (default 5 s). See [test-generation.md](test-generation.md).

## `auditwright pentest URL --i-am-authorized`

Non-destructive web checks against one origin. `--delay` (default 0.25 s between requests),
`--max-requests` (default 120), `--fail-on`, `-f`, `-o`. See [pentest.md](pentest.md).

## `auditwright netscan TARGETS --i-am-authorized`

Scans hosts and CIDRs you own (`192.168.1.0/24`, `10.0.0.5,nas.local`) for open TCP ports and exposed
services. Options: `--ports top|22,80,8000-8100,6380=redis`, `--allow-public`, `--max-hosts` (default 1024),
`--timeout`, `--workers`, `--web` (pen-test every web service found), `--name`, `-f`, `-o`, `--fail-on`.
`auditwright full --netscan TARGETS --i-am-authorized` adds the network to a project report.
See [netscan.md](netscan.md).

## `auditwright baseline [path]`

Runs a scan and writes the fingerprints of every current finding to `.auditwright-baseline.json`
(`--file` to change). Fingerprints survive line moves and whitespace edits.

## `auditwright rules`

Lists every rule. `--format md` prints the table used in [rules.md](rules.md); `--format json` for tooling.

## `auditwright init [path]`

Writes a starter `auditwright.json` and prints a CI snippet.

## `auditwright doctor`

Prints versions, whether git is available, whether the OSV database is reachable, and the rule count.
Paste it into bug reports.
