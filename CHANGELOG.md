# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.2] - 2026-12-04

### Fixed

- `action.yml` in 0.1.1 was not valid YAML (an unquoted colon in the description), so the GitHub Action
  could not load. Use `@v0.1.2` or later. The Python package was not affected.

## [0.1.1] - 2026-12-04

### Changed

- Shorter GitHub Action description so the Action can be listed on the GitHub Marketplace.

## [0.1.0] - 2026-12-04

First public release.

### Added

- `scan` and `full`: static audit across code, secrets, dependencies, CI/IaC configuration, hidden
  characters and cryptography, with 229 rules mapped to CWE and the OWASP Top 10 / OWASP LLM Top 10.
- The attacker's view: an exploit narrative with a concrete payload for every finding, and attack chains
  that connect findings from entry point to impact.
- `netscan`: authorised network exposure scan with read-only probes for unauthenticated Redis, MongoDB,
  Elasticsearch, CouchDB, Docker, kubelet, memcached, MQTT and rsync, anonymous FTP, Telnet, old SSH,
  remote-administration and file-sharing ports, admin consoles and TLS; optional web pen test of every
  web service found.
- Python analysis on the syntax tree with intra-procedural taint tracking for user input and LLM output,
  sanitiser awareness and route-parameter typing.
- Line rules for JavaScript/TypeScript, Go, PHP, Ruby, Java/Kotlin, C# and shell.
- Secret detection with 29 provider detectors, an entropy-gated generic detector and safe git-history scanning.
- Dependency audit: 14 lockfile formats, OSV batch lookups, CVSS v3 scoring, malicious-package alerts and
  lockfile hygiene checks.
- GitHub Actions, Dockerfile, docker-compose, Kubernetes, Terraform and web-server configuration rules.
- Trojan Source, Unicode tag-character prompt smuggling, zero-width and homoglyph detection.
- Post-quantum cryptography inventory and weak-crypto rules.
- `test`: runs pytest (with branch coverage), unittest, Jest, Vitest, `npm test`, `go test` and `cargo test`.
- `gen-tests`: type-driven edge-case and security tests for untested Python functions, with cross-module
  side-effect detection so generated tests never write, delete, execute or touch the network.
- `pentest`: authorised, non-destructive checks of a live origin (TLS, headers, CSP, cookies, CORS, exposed
  files, debug consoles, error disclosure, open redirects, reflection, GraphQL introspection).
- Reports: responsive, JavaScript-free HTML dashboard with strict CSP; SARIF 2.1.0; JUnit XML; Markdown;
  JSON; CSV with formula-injection protection.
- Baselines, `auditwright.json` configuration, inline suppressions, GitHub Action, pre-commit hooks.
