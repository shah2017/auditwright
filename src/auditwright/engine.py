"""Run the selected analyzers over a project and assemble one report."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import deps as deps_mod
from . import inventory, secrets
from ._util import utc_now
from ._version import __version__
from .attack import finalize
from .config import Config, load_baseline
from .model import Finding, Report
from .rules import crypto, iac, python_ast, unicode
from .rules.base import run_patterns
from .rules.iac import PATTERNS as IAC_PATTERNS
from .rules.patterns import RULES as LANG_PATTERNS
from .walk import Project

ANALYZERS = ("code", "secrets", "deps", "config", "unicode", "crypto")


@dataclass
class Options:
    analyzers: tuple[str, ...] = ANALYZERS
    offline: bool = False
    history: bool = False
    history_commits: int = 2000
    exclude: list[str] = field(default_factory=list)
    include_ignored: bool = False
    baseline: str = ""
    config_path: str | None = None
    name: str = ""
    progress: Callable[[str], None] | None = None


def scan(root: Path, opts: Options | None = None) -> Report:
    opts = opts or Options()
    cfg = Config.load(root, opts.config_path)
    project = Project(root, exclude=[*cfg.exclude, *opts.exclude], include_ignored=opts.include_ignored)
    # Reports show a project name, never the absolute local path (which can leak user names).
    report = Report(tool_version=__version__, target=opts.name or project.root.name or "project", started=utc_now())
    say = opts.progress or (lambda _m: None)
    files = project.files()
    say(f"{len(files)} files in scope")
    report.inventory = inventory.build(project)
    findings: list[Finding] = []

    def run(name: str, fn: Callable[[], list[Finding]]) -> None:
        if name.split(":")[0] not in opts.analyzers:
            return
        say(f"running {name}")
        try:
            findings.extend(fn())
        except Exception as exc:  # noqa: BLE001 - one analyzer failing must not lose the rest of the report
            report.errors.append(f"{name} analyzer failed: {type(exc).__name__}: {exc}")
        if name.split(":")[0] not in report.analyzers:
            report.analyzers.append(name.split(":")[0])

    run("code:python", lambda: list(python_ast.analyze(files)))
    run("code:patterns", lambda: list(run_patterns([*LANG_PATTERNS, *IAC_PATTERNS], files)))
    run("config", lambda: list(iac.analyze(files)))
    run("unicode", lambda: list(unicode.analyze(files)))
    run("secrets", lambda: list(secrets.scan_files(files)))
    if "secrets" in opts.analyzers and opts.history:
        say("scanning git history")
        hist, err = secrets.scan_history(project.root, max_commits=opts.history_commits)
        current = {(f.rule_id, f.snippet) for f in findings}
        findings.extend(f for f in hist if (f.rule_id, f.snippet) not in current)
        if err:
            report.errors.append(err)
    if "crypto" in opts.analyzers:
        say("running crypto")
        cf, inv = crypto.analyze(files)
        findings.extend(cf)
        report.crypto_inventory = inv
        report.analyzers.append("crypto")
    if "deps" in opts.analyzers:
        say("collecting dependencies")
        deps, dep_findings = deps_mod.collect(project)
        findings.extend(dep_findings)
        if deps and not opts.offline:
            say(f"checking {len(deps)} packages against OSV")
            vf, errs = deps_mod.query_osv(deps)
            findings.extend(vf)
            report.errors.extend(errs)
        elif deps:
            report.notes.append("Offline mode: dependency vulnerabilities were not checked.")
        report.dependencies = deps_mod.inventory_rows(deps)
        report.analyzers.append("deps")

    # De-duplicate (the same issue can be reached by two rules on one line).
    unique: dict[tuple[str, str, int, str], Finding] = {}
    for f in findings:
        unique.setdefault((f.rule_id, f.file, f.line, f.message), f)
    kept, report.suppressed = cfg.apply(list(unique.values()))
    baseline_path = opts.baseline or cfg.baseline
    if baseline_path:
        known = load_baseline((root / baseline_path) if not Path(baseline_path).is_absolute() else Path(baseline_path))
        before = len(kept)
        kept = [f for f in kept if f.fingerprint not in known]
        report.baseline_matched = before - len(kept)
    report.findings = kept
    finalize(report)
    report.finished = utc_now()
    return report
