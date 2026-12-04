"""Command-line interface.

Exit codes: 0 = clean, 1 = findings at or above --fail-on (or failing tests),
2 = usage or runtime error.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import netscan as netscan_mod
from . import pentest as pentest_mod
from . import testgen, testrun
from ._util import atomic_write, safe_term, utc_now
from ._version import __version__
from .attack import finalize
from .config import CONFIG_NAME, Config, ConfigError, write_baseline
from .engine import ANALYZERS, Options, scan
from .model import RANK, SEVERITIES, Report
from .report.formats import to_csv, to_json, to_junit, to_markdown, to_sarif, to_text
from .report.html import render as to_html
from .rules.base import REGISTRY
from .walk import Project

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
FORMATS = ("text", "html", "md", "json", "sarif", "junit", "csv")
EXT = {"html": "html", "md": "md", "json": "json", "sarif": "sarif", "junit": "junit.xml", "csv": "csv"}


def _progress(quiet: bool):
    if quiet or not sys.stderr.isatty():
        return None
    return lambda m: print(f"  - {m}", file=sys.stderr)


def _formats(values: list[str] | None, default: list[str]) -> list[str]:
    out: list[str] = []
    for v in values or default:
        for part in v.split(","):
            part = part.strip().lower()
            if part == "all":
                out += [f for f in FORMATS if f != "text"]
            elif part:
                if part not in FORMATS:
                    raise ConfigError(f"unknown format {part!r} (choose from {', '.join(FORMATS)}, all)")
                out.append(part)
    return list(dict.fromkeys(out))


def emit(
    report: Report, formats: list[str], out_dir: Path, *, quiet: bool, fail_on: str, min_severity: str
) -> list[Path]:
    written = []
    renderers = {"html": to_html, "md": to_markdown, "json": to_json, "sarif": to_sarif, "csv": to_csv,
                 "junit": lambda r: to_junit(r, fail_on)}  # fmt: skip
    for fmt in formats:
        if fmt == "text":
            continue
        path = out_dir / f"auditwright.{EXT[fmt]}"
        atomic_write(path, renderers[fmt](report).encode("utf-8"))
        written.append(path)
    if "text" in formats or not quiet:
        print(to_text(report, color=sys.stdout.isatty() and not os.environ.get("NO_COLOR"), min_severity=min_severity))
    for p in written:
        print(f"wrote {p}", file=sys.stderr)
    return written


def _exit_for(report: Report, fail_on: str) -> int:
    failing = any(RANK[f.severity] >= RANK[fail_on] for f in report.findings)
    tests_failed = any(
        r.exit_code not in (0, None) or r.counts()["failed"] or r.counts()["error"] for r in report.test_runs
    )
    return EXIT_FINDINGS if failing or tests_failed else EXIT_OK


def _options(args, root: Path) -> Options:
    only = [a.strip() for a in (args.only or ",".join(ANALYZERS)).split(",") if a.strip()]
    skip = {a.strip() for a in (args.skip or "").split(",") if a.strip()}
    bad = [a for a in [*only, *skip] if a not in ANALYZERS]
    if bad:
        raise ConfigError(f"unknown analyzer(s) {', '.join(bad)} (choose from {', '.join(ANALYZERS)})")
    return Options(
        analyzers=tuple(a for a in only if a not in skip),
        offline=args.offline,
        history=args.history,
        history_commits=args.history_commits,
        exclude=args.exclude or [],
        include_ignored=args.include_ignored,
        baseline=args.baseline or "",
        config_path=args.config,
        name=args.name or "",
        progress=_progress(args.quiet),
    )


def _fail_on(args, root: Path) -> str:
    return args.fail_on or Config.load(root, args.config).fail_on


def cmd_scan(args) -> int:
    root = Path(args.path).resolve()
    if not root.is_dir():
        raise ConfigError(f"{root} is not a directory")
    report = scan(root, _options(args, root))
    fail_on = _fail_on(args, root)
    emit(
        report,
        _formats(args.format, ["text"]),
        Path(args.output),
        quiet=args.quiet,
        fail_on=fail_on,
        min_severity=args.min_severity,
    )
    return _exit_for(report, fail_on)


def cmd_full(args) -> int:
    root = Path(args.path).resolve()
    if not root.is_dir():
        raise ConfigError(f"{root} is not a directory")
    if (args.pentest or args.netscan) and not args.i_am_authorized:
        raise ConfigError(
            "--pentest/--netscan need --i-am-authorized: only test systems you own or have permission to test"
        )
    report = scan(root, _options(args, root))
    if args.run_tests:
        print("running the project's tests (this executes project code)...", file=sys.stderr)
        report.test_runs = testrun.run_all(Project(root), timeout=args.test_timeout)
        report.analyzers.append("tests")
    if args.pentest:
        findings, facts = pentest_mod.run(args.pentest, delay=args.delay, max_requests=args.max_requests)
        report.findings.extend(findings)
        report.pentest = facts
        report.analyzers.append("pentest")
        finalize(report)
    if args.netscan:
        try:
            findings, facts = netscan_mod.run(args.netscan, progress=_progress(args.quiet))
        except netscan_mod.ScopeError as exc:
            raise ConfigError(str(exc)) from exc
        report.findings.extend(findings)
        report.network = facts
        report.analyzers.append("network")
        finalize(report)
    gen = testgen.find_targets(Project(root))
    if gen.targets or gen.already_tested:
        report.notes.append(
            f"Test coverage gaps: {len(gen.targets)} public Python functions have no test that mentions them "
            f"({gen.already_tested} do). Run `auditwright gen-tests --write` to generate edge-case tests."
        )
    report.finished = utc_now()
    fail_on = _fail_on(args, root)
    emit(
        report,
        _formats(args.format, ["all"]),
        Path(args.output),
        quiet=args.quiet,
        fail_on=fail_on,
        min_severity=args.min_severity,
    )
    return _exit_for(report, fail_on)


def cmd_test(args) -> int:
    root = Path(args.path).resolve()
    project = Project(root)
    frameworks = [args.framework] if args.framework else None
    if not frameworks and not testrun.detect(project):
        print("no test suites detected", file=sys.stderr)
        return EXIT_OK
    print("running the project's tests (this executes project code)...", file=sys.stderr)
    report = Report(tool_version=__version__, target=root.name or "project", started=utc_now(), analyzers=["tests"])
    report.test_runs = testrun.run_all(project, timeout=args.timeout, coverage=not args.no_coverage, only=frameworks)
    report.finished = utc_now()
    emit(
        report,
        _formats(args.format, ["text"]),
        Path(args.output),
        quiet=args.quiet,
        fail_on="critical",
        min_severity="info",
    )
    return _exit_for(report, "critical")


def cmd_gen_tests(args) -> int:
    root = Path(args.path).resolve()
    result = testgen.generate(Project(root), args.out, args.timeout)
    print(f"{len(result.targets)} untested public functions, {result.already_tested} already referenced by tests, "
          f"{len(result.skipped)} skipped for possible side effects")  # fmt: skip
    for s in result.skipped[:30]:
        print(f"  skipped {safe_term(s['function'])}: {safe_term(s['reason'])}")
    if not args.write:
        for t in result.targets[:50]:
            print(f"  would test {safe_term(t.module)}.{safe_term(t.name)} ({safe_term(t.file)}:{t.line})")
        print("preview only; add --write to create the test files")
        return EXIT_OK
    for rel, source in result.files.items():
        dest = root / rel
        if dest.exists() and not args.force:
            print(f"  exists, not overwritten: {rel} (use --force)")
            continue
        atomic_write(dest, source.encode("utf-8"))
        print(f"  wrote {rel}")
    if result.files:
        print("Review the generated tests, then run them with: python -m pytest " + args.out)
    return EXIT_OK


def cmd_pentest(args) -> int:
    if not args.i_am_authorized:
        raise ConfigError(
            "refusing to test without --i-am-authorized: only test systems you own or have written permission to test"
        )
    report = Report(tool_version=__version__, target=args.url, started=utc_now(), analyzers=["pentest"])
    print(f"testing {safe_term(args.url)} (up to {args.max_requests} requests, {args.delay}s apart)", file=sys.stderr)
    report.findings, report.pentest = pentest_mod.run(args.url, delay=args.delay, max_requests=args.max_requests)
    finalize(report)
    report.finished = utc_now()
    fail_on = args.fail_on or "high"
    emit(
        report,
        _formats(args.format, ["text"]),
        Path(args.output),
        quiet=args.quiet,
        fail_on=fail_on,
        min_severity=args.min_severity,
    )
    return _exit_for(report, fail_on)


def cmd_netscan(args) -> int:
    if not args.i_am_authorized:
        raise ConfigError(
            "refusing to scan without --i-am-authorized: only scan networks you own or have written permission to test"
        )
    try:
        ports = netscan_mod.parse_ports(args.ports)
        hosts = netscan_mod.expand_targets(args.targets, allow_public=args.allow_public, max_hosts=args.max_hosts)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    print(f"scanning {len(hosts)} hosts on {len(ports)} ports (read-only probes)", file=sys.stderr)
    report = Report(
        tool_version=__version__, target=args.name or args.targets, started=utc_now(), analyzers=["network"]
    )
    scanner = netscan_mod.NetScan(
        hosts, ports=ports, timeout=args.timeout, workers=args.workers, progress=_progress(args.quiet)
    )
    report.findings, report.network = scanner.run()
    if args.web:
        for h in report.network.get("hosts", []):
            for svc in h["services"]:
                if svc["service"] in ("http", "https") and svc.get("status"):
                    found, _facts = pentest_mod.run(
                        f"{svc['service']}://{h['host']}:{svc['port']}/", delay=0.1, max_requests=60
                    )
                    report.findings.extend(found)
                    svc["web_findings"] = len(found)
    finalize(report)
    report.finished = utc_now()
    if not args.quiet:
        for h in report.network.get("hosts", []):
            ports_txt = ", ".join(f"{s['port']}/{s['service']}" for s in h["services"])
            print(f"  {h['host']:<16} {safe_term(ports_txt, 160)}", file=sys.stderr)
    fail_on = args.fail_on or "high"
    emit(
        report,
        _formats(args.format, ["text"]),
        Path(args.output),
        quiet=args.quiet,
        fail_on=fail_on,
        min_severity=args.min_severity,
    )
    return _exit_for(report, fail_on)


def cmd_baseline(args) -> int:
    root = Path(args.path).resolve()
    opts = _options(args, root)
    opts.baseline = ""
    report = scan(root, opts)
    dest = root / args.file
    write_baseline(dest, report.findings)
    print(
        f'wrote {dest} with {len(report.findings)} accepted findings; use --baseline {args.file} (or set "baseline" in {CONFIG_NAME})'
    )
    return EXIT_OK


def cmd_rules(args) -> int:
    rules = sorted(REGISTRY.values(), key=lambda r: r.id)
    if args.format == "json":
        print(json.dumps([r.__dict__ for r in rules], indent=2))
    elif args.format == "md":
        print("| ID | Severity | Area | Title | CWE | OWASP |\n|---|---|---|---|---|---|")
        for r in rules:
            print(f"| {r.id} | {r.severity} | {r.category} | {r.title} | {r.cwe} | {r.owasp} |")
    else:
        for r in rules:
            print(f"{r.id:<14} {r.severity:<9} {r.category:<13} {r.title}")
        print(f"\n{len(rules)} rules")
    return EXIT_OK


TEMPLATE = {
    "exclude": ["tests/fixtures/"],
    "disable": [],
    "severity": {},
    "ignore": [],
    "fail_on": "high",
    "baseline": "",
}


def cmd_init(args) -> int:
    root = Path(args.path).resolve()
    dest = root / CONFIG_NAME
    if dest.exists() and not args.force:
        raise ConfigError(f"{dest} exists (use --force)")
    atomic_write(dest, (json.dumps(TEMPLATE, indent=2) + "\n").encode())
    print(f"wrote {dest}")
    print("CI example (GitHub Actions):\n"
          "  - run: pip install auditwright\n"
          "  - run: auditwright scan --format sarif,html,junit -o auditwright-report --fail-on high")  # fmt: skip
    return EXIT_OK


def cmd_doctor(args) -> int:
    from .net import Http

    print(f"auditwright {__version__}")
    print(f"python {sys.version.split()[0]} on {sys.platform}")
    git = shutil.which("git")
    print(f"git: {'found' if git else 'not found (history scanning unavailable)'}")
    if git:
        try:
            out = subprocess.run(
                [git, "--version"], capture_output=True, text=True, timeout=10, check=False
            ).stdout.strip()
            print(f"  {out}")
        except (OSError, subprocess.TimeoutExpired):
            pass
    try:
        r = Http(timeout=10).post_json(
            "https://api.osv.dev/v1/query", {"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "2.4.1"}
        )
        print(f"OSV database: reachable (HTTP {r.status})")
    except OSError as exc:
        print(f"OSV database: unreachable ({type(exc).__name__}); use --offline")
    print(f"rules: {len(REGISTRY)}")
    return EXIT_OK


def _add_scan_args(p: argparse.ArgumentParser, default_formats: str) -> None:
    p.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    p.add_argument(
        "-f",
        "--format",
        action="append",
        help=f"output formats, comma separated: {', '.join(FORMATS)}, all (default: {default_formats})",
    )
    p.add_argument(
        "-o", "--output", default="auditwright-report", help="directory for report files (default: auditwright-report)"
    )
    p.add_argument("--only", help=f"run only these analyzers: {','.join(ANALYZERS)}")
    p.add_argument("--skip", help="skip these analyzers")
    p.add_argument("--offline", action="store_true", help="do not query the vulnerability database")
    p.add_argument("--history", action="store_true", help="also scan git history for secrets")
    p.add_argument("--history-commits", type=int, default=2000, help="commits to scan with --history (default 2000)")
    p.add_argument("--exclude", action="append", help="path or glob to exclude (repeatable)")
    p.add_argument("--include-ignored", action="store_true", help="also scan files ignored by .gitignore")
    p.add_argument("--baseline", help="only report findings not in this baseline file")
    p.add_argument("--config", help=f"config file (default: ./{CONFIG_NAME})")
    p.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        help="exit 1 when a finding is at least this severe (default from config: high)",
    )
    p.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="low",
        help="lowest severity printed in the terminal (default low)",
    )
    p.add_argument("-q", "--quiet", action="store_true", help="no terminal report or progress")
    p.add_argument("--name", help="project name shown in reports (default: the directory name)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="auditwright",
        description="Security audit, vulnerability check, test run, test generation and pen test reports for any project.",
    )
    p.add_argument("--version", action="version", version=f"auditwright {__version__}")
    sub = p.add_subparsers(dest="command", metavar="command")

    s = sub.add_parser("scan", help="static security audit: code, secrets, dependencies, config, unicode, crypto")
    _add_scan_args(s, "text")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("full", help="scan + optional tests and pen test; writes every report format")
    _add_scan_args(s, "all")
    s.add_argument("--run-tests", action="store_true", help="run the project's test suites (executes project code)")
    s.add_argument("--test-timeout", type=float, default=900.0)
    s.add_argument("--pentest", metavar="URL", help="also pen test this URL (requires --i-am-authorized)")
    s.add_argument(
        "--i-am-authorized",
        action="store_true",
        help="confirm you own the target or have written permission to test it",
    )
    s.add_argument("--delay", type=float, default=0.25)
    s.add_argument("--max-requests", type=int, default=120)
    s.add_argument(
        "--netscan",
        metavar="TARGETS",
        help="also scan these hosts/CIDRs for exposed services (requires --i-am-authorized)",
    )
    s.set_defaults(func=cmd_full)

    s = sub.add_parser(
        "netscan", help="authorised network exposure scan: open ports, unauthenticated services, weak protocols"
    )
    s.add_argument("targets", help="IPs, CIDRs or host names, comma separated (for example 192.168.1.0/24)")
    s.add_argument(
        "--i-am-authorized",
        action="store_true",
        help="confirm you own the network or have written permission to scan it",
    )
    s.add_argument("--ports", default="top", help="'top' (default), or a list like 22,80,8000-8100,6380=redis")
    s.add_argument(
        "--allow-public", action="store_true", help="allow public IP addresses (only with written permission)"
    )
    s.add_argument("--max-hosts", type=int, default=1024)
    s.add_argument("--timeout", type=float, default=0.8, help="connect timeout per port in seconds")
    s.add_argument("--workers", type=int, default=64, help="parallel connections (default 64, max 256)")
    s.add_argument("--web", action="store_true", help="also run the web pen test against every web service found")
    s.add_argument("--name", help="name shown in reports")
    s.add_argument("-f", "--format", action="append")
    s.add_argument("-o", "--output", default="auditwright-report")
    s.add_argument("--fail-on", choices=SEVERITIES)
    s.add_argument("--min-severity", choices=SEVERITIES, default="low")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(func=cmd_netscan)

    s = sub.add_parser("test", help="detect and run the project's tests (executes project code)")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--framework", choices=["pytest", "unittest", "jest", "vitest", "npm", "go", "cargo"])
    s.add_argument("--timeout", type=float, default=900.0)
    s.add_argument("--no-coverage", action="store_true")
    s.add_argument("-f", "--format", action="append")
    s.add_argument("-o", "--output", default="auditwright-report")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(func=cmd_test)

    s = sub.add_parser("gen-tests", help="generate edge-case and security tests for untested Python functions")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--write", action="store_true", help="write the files (default: preview)")
    s.add_argument("--out", default="tests/generated", help="directory for generated tests (default tests/generated)")
    s.add_argument("--timeout", type=float, default=5.0, help="seconds each generated call may take")
    s.add_argument("--force", action="store_true", help="overwrite existing generated files")
    s.set_defaults(func=cmd_gen_tests)

    s = sub.add_parser("pentest", help="authorised, non-destructive web pen test of one origin")
    s.add_argument("url")
    s.add_argument(
        "--i-am-authorized",
        action="store_true",
        help="confirm you own the target or have written permission to test it",
    )
    s.add_argument("--delay", type=float, default=0.25, help="seconds between requests (default 0.25)")
    s.add_argument("--max-requests", type=int, default=120)
    s.add_argument("-f", "--format", action="append")
    s.add_argument("-o", "--output", default="auditwright-report")
    s.add_argument("--fail-on", choices=SEVERITIES)
    s.add_argument("--min-severity", choices=SEVERITIES, default="info")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(func=cmd_pentest)

    s = sub.add_parser("baseline", help="accept current findings; later scans report only new ones")
    _add_scan_args(s, "text")
    s.add_argument("--file", default=".auditwright-baseline.json")
    s.set_defaults(func=cmd_baseline)

    s = sub.add_parser("rules", help="list every rule")
    s.add_argument("--format", choices=["text", "json", "md"], default="text")
    s.set_defaults(func=cmd_rules)

    s = sub.add_parser("init", help=f"write a starter {CONFIG_NAME}")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("doctor", help="check the environment (git, network access to the vulnerability database)")
    s.set_defaults(func=cmd_doctor)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return EXIT_ERROR
    try:
        return args.func(args)
    except ConfigError as exc:
        print(f"auditwright: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
