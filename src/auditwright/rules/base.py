"""Rule registry and the line-oriented pattern engine.

Pattern rules run per line (so every regex sees bounded input and the scan stays
linear in file size), skip comment lines for the file's language, and honour
inline suppressions::

    risky_call()  # auditwright: ignore[AW-PY-001]
    risky_call()  // auditwright: ignore
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from ..model import Finding, RuleMeta
from ..walk import SourceFile

REGISTRY: dict[str, RuleMeta] = {}

_SUPPRESS = re.compile(r"auditwright:\s*ignore(?:\[([A-Za-z0-9_,\- ]+)\])?")

COMMENT_PREFIXES = {
    "Python": ("#",),
    "Shell": ("#",),
    "PowerShell": ("#",),
    "Ruby": ("#",),
    "YAML": ("#",),
    "Terraform": ("#", "//"),
    "Elixir": ("#",),
    "R": ("#",),
    "Dockerfile": ("#",),
    "SQL": ("--",),
    "Lua": ("--",),
    "HTML": ("<!--",),
}
_C_STYLE = ("//", "/*", "*")


def register(meta: RuleMeta) -> RuleMeta:
    if meta.id in REGISTRY and REGISTRY[meta.id] != meta:
        raise ValueError(f"duplicate rule id {meta.id}")
    REGISTRY[meta.id] = meta
    return meta


def is_comment(line: str, language: str) -> bool:
    s = line.lstrip()
    if not s:
        return True
    prefixes = COMMENT_PREFIXES.get(language, _C_STYLE)
    return s.startswith(prefixes)


def suppressed(line: str, rule_id: str) -> bool:
    m = _SUPPRESS.search(line)
    if not m:
        return False
    if not m.group(1):
        return True
    return rule_id in {x.strip() for x in m.group(1).split(",")}


def snippet(line: str) -> str:
    return line.strip()[:240]


@dataclass(frozen=True)
class PatternRule:
    meta: RuleMeta
    languages: frozenset[str]
    pattern: re.Pattern[str]
    message: str
    unless: re.Pattern[str] | None = None
    confidence: str = "medium"
    files: re.Pattern[str] | None = None  # optional filter on the relative path

    def applies(self, f: SourceFile) -> bool:
        if self.languages and f.language not in self.languages:
            return False
        return not (self.files and not self.files.search(f.rel))


def pattern_rule(
    rule_id: str,
    title: str,
    category: str,
    severity: str,
    languages: Iterable[str],
    pattern: str,
    message: str,
    *,
    cwe: str = "",
    owasp: str = "",
    fix: str = "",
    unless: str | None = None,
    confidence: str = "medium",
    files: str | None = None,
    flags: int = 0,
) -> PatternRule:
    meta = register(RuleMeta(rule_id, title, category, severity, cwe, owasp, fix, message))
    return PatternRule(
        meta,
        frozenset(languages),
        re.compile(pattern, flags),
        message,
        re.compile(unless, flags) if unless else None,
        confidence,
        re.compile(files) if files else None,
    )


def run_patterns(rules: list[PatternRule], files: Iterable[SourceFile]) -> Iterator[Finding]:
    for f in files:
        applicable = [r for r in rules if r.applies(f)]
        if not applicable:
            continue
        for lineno, line in enumerate(f.lines(), 1):
            if len(line) > 4000:  # minified bundles: not human-written code
                continue
            if is_comment(line, f.language):
                continue
            for r in applicable:
                m = r.pattern.search(line)
                if not m or (r.unless and r.unless.search(line)) or suppressed(line, r.meta.id):
                    continue
                yield Finding.from_rule(
                    r.meta,
                    r.message,
                    file=f.rel,
                    line=lineno,
                    column=m.start() + 1,
                    snippet=snippet(line),
                    confidence=r.confidence,
                )
