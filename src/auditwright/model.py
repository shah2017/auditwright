"""Shared data model: findings, rules metadata and the assembled report."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")
RANK = {s: i for i, s in enumerate(SEVERITIES)}
CONFIDENCES = ("low", "medium", "high")

CATEGORIES = {
    "code": "Code security",
    "secrets": "Secrets",
    "deps": "Vulnerable and risky dependencies",
    "config": "CI, container and infrastructure configuration",
    "ai": "AI and LLM risks",
    "unicode": "Hidden and deceptive characters",
    "crypto": "Cryptography and post-quantum readiness",
    "supply-chain": "Supply chain",
    "pentest": "Live target (pen test)",
    "tests": "Tests",
    "chain": "Attack chains",
    "network": "Network exposure",
}


@dataclass(frozen=True)
class RuleMeta:
    id: str
    title: str
    category: str
    severity: str
    cwe: str = ""
    owasp: str = ""
    fix: str = ""
    description: str = ""


@dataclass
class Finding:
    rule_id: str
    title: str
    category: str
    severity: str
    message: str
    file: str = ""
    line: int = 0
    column: int = 0
    snippet: str = ""
    confidence: str = "medium"
    cwe: str = ""
    owasp: str = ""
    fix: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if self.severity not in RANK:
            raise ValueError(f"unknown severity {self.severity!r}")
        if not self.fingerprint:
            self.fingerprint = make_fingerprint(self.rule_id, self.file, self.snippet or self.message)

    @classmethod
    def from_rule(cls, rule: RuleMeta, message: str, **kw: Any) -> Finding:
        return cls(
            rule_id=rule.id,
            title=rule.title,
            category=rule.category,
            severity=kw.pop("severity", rule.severity),
            message=message,
            cwe=rule.cwe,
            owasp=rule.owasp,
            fix=rule.fix,
            **kw,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_WS = re.compile(r"\s+")


def make_fingerprint(rule_id: str, file: str, text: str) -> str:
    """Stable identity for a finding that survives line shifts and whitespace edits."""
    norm = _WS.sub(" ", text).strip()
    return hashlib.sha256(f"{rule_id}|{file}|{norm}".encode()).hexdigest()[:20]


@dataclass
class TestCase:
    __test__ = False  # a data record, not a pytest test class

    name: str
    classname: str = ""
    status: str = "passed"  # passed | failed | error | skipped
    time: float = 0.0
    message: str = ""


@dataclass
class TestRun:
    __test__ = False

    framework: str
    command: list[str]
    exit_code: int | None
    duration: float
    cases: list[TestCase] = field(default_factory=list)
    output_tail: str = ""
    error: str = ""
    coverage: float | None = None

    def counts(self) -> dict[str, int]:
        out = {"passed": 0, "failed": 0, "error": 0, "skipped": 0}
        for c in self.cases:
            out[c.status] = out.get(c.status, 0) + 1
        return out


@dataclass
class Report:
    tool_version: str
    target: str
    started: str
    finished: str = ""
    findings: list[Finding] = field(default_factory=list)
    inventory: dict[str, Any] = field(default_factory=dict)
    dependencies: list[dict[str, Any]] = field(default_factory=list)
    crypto_inventory: list[dict[str, Any]] = field(default_factory=list)
    test_runs: list[TestRun] = field(default_factory=list)
    pentest: dict[str, Any] = field(default_factory=dict)
    network: dict[str, Any] = field(default_factory=dict)
    analyzers: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    suppressed: int = 0
    baseline_matched: int = 0

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-RANK[f.severity], f.category, f.file, f.line, f.rule_id))

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(SEVERITIES, 0)
        for f in self.findings:
            out[f.severity] += 1
        return out

    def by_category(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = {}
        for f in self.sorted_findings():
            out.setdefault(f.category, []).append(f)
        return out

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.sorted_findings()]
        d["summary"] = {"counts": self.counts(), **score(self)}
        return d


def score(report: Report) -> dict[str, Any]:
    """A 0-100 risk score and letter grade.

    Each finding costs points by severity, scaled by confidence, with diminishing
    returns per rule so one noisy rule cannot dominate the grade.
    """
    weights = {"critical": 25.0, "high": 10.0, "medium": 4.0, "low": 1.0, "info": 0.0}
    conf = {"high": 1.0, "medium": 0.75, "low": 0.4}
    per_rule: dict[str, float] = {}
    for f in report.findings:
        per_rule[f.rule_id] = per_rule.get(f.rule_id, 0.0) + weights[f.severity] * conf.get(f.confidence, 0.75)
    penalty = sum(v if v <= 25 else 25 + (v - 25) ** 0.5 for v in per_rule.values())
    value = max(0, round(100 - penalty))
    if any(f.severity == "critical" for f in report.findings):
        value = min(value, 49)
    grade = "A" if value >= 90 else "B" if value >= 80 else "C" if value >= 65 else "D" if value >= 50 else "F"
    return {"score": value, "grade": grade}
