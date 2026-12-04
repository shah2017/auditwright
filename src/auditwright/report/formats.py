"""Machine and text report formats: JSON, SARIF 2.1.0, JUnit XML, CSV, Markdown and terminal text."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from xml.sax.saxutils import escape as xml_escape

from .._util import safe_term
from .._version import __version__
from ..model import CATEGORIES, RANK, SEVERITIES, Report, score

SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, default=str)


def to_sarif(report: Report) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in report.sorted_findings():
        if not f.file or "://" in f.file:
            continue  # SARIF consumers need a repository file location
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": "".join(w.capitalize() for w in f.title.replace("-", " ").split() if w.isalnum())[:80]
                or f.rule_id,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.fix or f.title},
                "help": {"text": f.fix or f.title, "markdown": f"**Fix:** {f.fix}" if f.fix else f.title},
                "properties": {
                    "security-severity": SECURITY_SEVERITY[f.severity],
                    "tags": ["security", f.category, *([f.cwe] if f.cwe else []), *([f.owasp] if f.owasp else [])],
                    "precision": {"high": "high", "medium": "medium", "low": "low"}.get(f.confidence, "medium"),
                },
            }
        region = {"startLine": max(1, f.line)}
        if f.column:
            region["startColumn"] = f.column
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f.message},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": f.file.replace("\\", "/")}, "region": region}}
                ],
                "partialFingerprints": {"auditwright/v1": f.fingerprint},
                "properties": {"severity": f.severity, "confidence": f.confidence},
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "auditwright",
                        "version": __version__,
                        "informationUri": "https://github.com/shah2017/auditwright",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2)


def to_junit(report: Report, fail_on: str = "medium") -> str:
    """Findings as failing test cases (one suite per category), plus executed test runs."""
    out = ['<?xml version="1.0" encoding="UTF-8"?>', f'<testsuites name="auditwright" tests="{len(report.findings)}">']
    for cat, items in report.by_category().items():
        failing = [f for f in items if RANK[f.severity] >= RANK[fail_on]]
        out.append(
            f'  <testsuite name="{xml_escape(CATEGORIES.get(cat, cat))}" tests="{len(items)}" failures="{len(failing)}">'
        )
        for f in items:
            name = xml_escape(f"{f.rule_id} {f.file}:{f.line}", {'"': "&quot;"})
            out.append(f'    <testcase classname="auditwright.{xml_escape(cat)}" name="{name}">')
            body = xml_escape(f"{f.message}\n{f.snippet}\nFix: {f.fix}")
            tag = "failure" if RANK[f.severity] >= RANK[fail_on] else "skipped"
            msg = xml_escape(f"[{f.severity}] {f.title}", {'"': "&quot;"})
            out.append(f'      <{tag} message="{msg}">{body}</{tag}>')
            out.append("    </testcase>")
        out.append("  </testsuite>")
    for run in report.test_runs:
        c = run.counts()
        out.append(
            f'  <testsuite name="{xml_escape(run.framework)}" tests="{len(run.cases)}" failures="{c["failed"]}" errors="{c["error"]}" time="{run.duration:.3f}">'
        )
        for t in run.cases:
            out.append(
                f'    <testcase classname="{xml_escape(t.classname, {chr(34): "&quot;"})}" name="{xml_escape(t.name, {chr(34): "&quot;"})}" time="{t.time:.3f}">'
            )
            if t.status in ("failed", "error"):
                out.append(f'      <failure message="{t.status}">{xml_escape(t.message)}</failure>')
            elif t.status == "skipped":
                out.append("      <skipped/>")
            out.append("    </testcase>")
        out.append("  </testsuite>")
    out.append("</testsuites>")
    return "\n".join(out) + "\n"


def _csv_safe(v: object) -> str:
    """Neutralise spreadsheet formula injection (CWE-1236)."""
    s = str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(report: Report) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = [
        "severity",
        "confidence",
        "category",
        "rule_id",
        "title",
        "file",
        "line",
        "message",
        "cwe",
        "owasp",
        "fix",
        "fingerprint",
    ]
    w.writerow(cols)
    for f in report.sorted_findings():
        w.writerow([_csv_safe(getattr(f, c)) for c in cols])
    return buf.getvalue()


def to_markdown(report: Report, limit: int = 200) -> str:
    counts = report.counts()
    sc = score(report)
    md = [f"# Security and quality report: {report.target}", ""]
    md.append(
        f"**Grade {sc['grade']}** (score {sc['score']}/100) · "
        + " · ".join(f"{s}: **{counts[s]}**" for s in reversed(SEVERITIES) if counts[s])
    )
    md.append("")
    md.append(
        f"_auditwright {report.tool_version} · {report.finished or report.started} · analyzers: {', '.join(report.analyzers)}_"
    )
    if report.errors:
        md += ["", "**Incomplete checks:** " + "; ".join(report.errors)]
    md += ["", "| Area | Findings |", "|---|---|"]
    for cat, items in report.by_category().items():
        c = Counter(f.severity for f in items)
        md.append(
            f"| {CATEGORIES.get(cat, cat)} | " + ", ".join(f"{c[s]} {s}" for s in reversed(SEVERITIES) if c[s]) + " |"
        )
    md += ["", "## Findings", "", "| Severity | Finding | Location | Fix |", "|---|---|---|---|"]
    for f in report.sorted_findings()[:limit]:
        loc = f"`{f.file}:{f.line}`" if f.line else (f"`{f.file}`" if f.file else "")
        msg = f.message.replace("|", "\\|").replace("\n", " ")[:300]
        md.append(f"| {f.severity} | **{f.title}** ({f.rule_id}): {msg} | {loc} | {f.fix.replace('|', '/')[:200]} |")
    if len(report.findings) > limit:
        md.append(f"\n_{len(report.findings) - limit} more findings in the JSON/HTML report._")
    vulnerable = [d for d in report.dependencies if d.get("vulns")]
    if report.dependencies:
        md += [
            "",
            "## Dependencies",
            "",
            f"{len(report.dependencies)} packages, {len(vulnerable)} with known vulnerabilities.",
        ]
    for run in report.test_runs:
        c = run.counts()
        md.append(f"\n**Tests ({run.framework}):** {c['passed']} passed, {c['failed']} failed, {c['error']} errors, {c['skipped']} skipped"
                  + (f", coverage {run.coverage:.1f}%" if run.coverage is not None else ""))  # fmt: skip
    return "\n".join(md) + "\n"


COLORS = {"critical": "\033[1;35m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}


def to_text(report: Report, *, color: bool = False, limit: int = 60, min_severity: str = "low") -> str:
    def c(sev: str, s: str) -> str:
        return f"{COLORS[sev]}{s}\033[0m" if color else s

    counts = report.counts()
    sc = score(report)
    lines = [f"auditwright {report.tool_version}: {report.target}", ""]
    shown = [f for f in report.sorted_findings() if RANK[f.severity] >= RANK[min_severity]]
    for cat, items in report.by_category().items():
        items = [f for f in items if f in shown]
        if not items:
            continue
        lines.append(CATEGORIES.get(cat, cat))
        for f in items[:limit]:
            loc = f"{f.file}:{f.line}" if f.line else f.file
            lines.append(f"  {c(f.severity, f.severity.upper().ljust(8))} {f.rule_id:<11} {safe_term(loc, 90)}")
            lines.append(f"           {safe_term(f.message, 200)}")
        if len(items) > limit:
            lines.append(f"           ... {len(items) - limit} more")
        lines.append("")
    for run in report.test_runs:
        cnt = run.counts()
        status = "ok" if run.exit_code == 0 else "FAILED" if run.exit_code is not None else "NOT RUN"
        cov = f", coverage {run.coverage:.1f}%" if run.coverage is not None else ""
        lines.append(f"Tests [{run.framework}] {status}: {cnt['passed']} passed, {cnt['failed']} failed, {cnt['error']} errors{cov}"
                     + (f" ({run.error})" if run.error else ""))  # fmt: skip
    if report.errors:
        lines.append("Incomplete: " + "; ".join(report.errors))
    summary = " ".join(f"{s}={counts[s]}" for s in reversed(SEVERITIES))
    lines.append(
        f"Grade {sc['grade']} (score {sc['score']}/100)  {summary}  suppressed={report.suppressed} baseline={report.baseline_matched}"
    )
    return "\n".join(lines)
