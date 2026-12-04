# How it works

```
project files --> walker --> analyzers ----------------------------> findings --> config, suppressions,
 (.gitignore,      |         code (Python AST + taint, line rules)              baseline --> report
  size caps,       |         secrets (files + git history)                                    |
  no symlinks)     |         deps (lockfile parsers -> OSV)                       HTML  SARIF  JUnit
                   |         config / IaC, hidden characters, crypto              Markdown  JSON  CSV
                   +-------> inventory (languages, frameworks, controls)
```

## File discovery

The walker honours `.gitignore` files at every level (globs, `**`, anchoring, directory-only patterns and
negation), skips vendored and generated trees, skips binary files and files over 2 MB, never follows
symlinks and stops at 200,000 files.

## Python taint tracking

Each function body is analysed on its syntax tree. Three kinds of taint are tracked through assignments,
f-strings and concatenation, method calls, containers (`parts.append(x)`, `d[k] = x`), loops, `with`
targets and walrus expressions, iterated to a fixpoint:

| Kind | Sources | Treated as |
|---|---|---|
| `user` | `request.args/form/json/...`, framework route parameters (except those typed `int`, `UUID`, ...), Lambda `event` | Attacker-controlled |
| `llm` | Results of chat/completion/agent calls (`client.chat.completions.create`, `.invoke`, `chain.run`, ...) | Attacker-influenced (prompt injection) |
| `cli` | `sys.argv`, `input()`, stdin | The operator's own input: not reported as injection, but still flagged when it reaches a shell or `eval` |

Sanitisers (`int()`, `shlex.quote`, `html.escape`, `secure_filename`, `os.path.basename`, ...) clear taint.
When tainted data reaches a sink (shell, `eval`/`exec`, SQL execution, file paths, outbound requests,
templates, markup, redirects, deserialisers, dynamic `getattr`) a finding is raised. Model output
reaching a sink gets its own AI rule family. Structural rules (disabled TLS verification, unsafe YAML,
weak hashes, debug mode, JWT without verification, `trust_remote_code`, ReDoS-prone patterns, ...) run on
the same tree without needing taint.

Analysis is intra-procedural: taint does not follow values across function calls.

## Other languages

JavaScript/TypeScript, Go, PHP, Ruby, Java/Kotlin, C# and shell use line rules keyed on the framework's
own request objects (`req.query`, `$_GET`, `params[...]`). Comment lines and minified lines are skipped.
Every regular expression runs on one line at a time and avoids nested quantifiers, so scanning is linear.

## Secrets

Provider detectors match exact token formats (high confidence). A generic detector catches
`password = "..."` style assignments but requires enough Shannon entropy and rejects placeholders and
environment references. Matches in tests, docs and fixtures are downgraded. History scanning reads only
added lines from `git log -p`, de-duplicated against current findings.

## Dependencies

Lockfiles are parsed with built-in parsers (TOML through the standard library). Unique packages are
sent to OSV's batch API, then advisory details are fetched in parallel and cached for three days.
Severity comes from the advisory's CVSS v3 vector (computed by a built-in calculator) or the database's
own rating; aliases are de-duplicated so one vulnerability is one finding; `MAL-` advisories are reported
as malicious packages.

## Scoring

Each finding costs points by severity (critical 25, high 10, medium 4, low 1) scaled by confidence. Points
per rule have diminishing returns past 25 so a single noisy rule cannot dominate. Any critical finding
caps the score at 49. Grades: A 90+, B 80+, C 65+, D 50+, F below.
