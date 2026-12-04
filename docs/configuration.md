# Configuration

Auditwright works with no configuration. To tune it, add `auditwright.json` to the project root
(`auditwright init` writes a starter file) or pass `--config FILE`.

```json
{
  "exclude": ["fixtures/", "vendor/legacy/", "*.min.js"],
  "disable": ["AW-PQ-001", "AW-WEB-*"],
  "severity": {"AW-GHA-005": "info", "AW-DOCKER-002": "low"},
  "ignore": [
    {"rule": "AW-PY-004", "path": "scripts/", "reason": "admin-only tooling, no user input"},
    {"fingerprint": "3f2a9c0d1e5b7a8c9d0e", "reason": "accepted risk, ticket SEC-142"}
  ],
  "fail_on": "high",
  "baseline": ".auditwright-baseline.json"
}
```

| Key | Meaning |
|---|---|
| `exclude` | Path prefixes or globs to skip, in addition to `.gitignore` and built-in excludes (`node_modules`, virtual environments, build output). |
| `disable` | Rule IDs to turn off. A trailing `*` disables a family. |
| `severity` | Override the severity of specific rules. |
| `ignore` | Suppress findings by any combination of `rule`, `path` prefix and `fingerprint`. Keep a `reason`. |
| `fail_on` | Default for `--fail-on`. |
| `baseline` | Default for `--baseline`. |

Suppressed findings are counted in every report, so nothing disappears silently.

## Inline suppressions

```python
subprocess.run(cmd, shell=True)  # auditwright: ignore[AW-PY-024]
```

```js
el.innerHTML = trustedTemplate; // auditwright: ignore[AW-JS-004]
```

`# auditwright: ignore` without a rule list suppresses every rule on that line. Prefer naming the rule.

## Environment variables

| Variable | Meaning |
|---|---|
| `AUDITWRIGHT_CACHE` | Directory for cached advisory details (default `~/.cache/auditwright`). |
| `NO_COLOR` | Disable colour in terminal output. |
