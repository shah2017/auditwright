"""Secret detection in files and in git history.

Provider-specific detectors (high confidence) are combined with a generic
"secret-looking assignment" detector gated by Shannon entropy and placeholder
filters. Reports never contain a full secret: values are redacted to a few
characters at either end.

History scanning runs ``git log -p`` with external diff drivers, text
conversion filters, pagers and fsmonitor disabled, so scanning an untrusted
repository cannot make git execute commands configured inside it.
"""

from __future__ import annotations

import math
import re
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass

from ._util import redact
from .model import Finding, RuleMeta
from .rules.base import register, suppressed
from .walk import SourceFile

A07 = "A07:2021 Identification and Authentication Failures"


@dataclass(frozen=True)
class Detector:
    meta: RuleMeta
    pattern: re.Pattern[str]
    group: int = 0
    min_entropy: float = 0.0


def _d(
    rule_id: str, name: str, pattern: str, *, severity: str = "high", group: int = 0, entropy: float = 0.0
) -> Detector:
    meta = register(
        RuleMeta(
            rule_id,
            f"Exposed secret: {name}",
            "secrets",
            severity,
            "CWE-798",
            A07,
            "Revoke and rotate this credential now, remove it from the code and history, and load it from the environment or a secret manager.",
        )
    )
    return Detector(meta, re.compile(pattern), group, entropy)


DETECTORS: list[Detector] = [
    _d("AW-SEC-001", "AWS access key ID", r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b", group=1),
    _d("AW-SEC-002", "AWS secret access key", r"(?i)aws.{0,20}?(?:secret|private).{0,20}?[\"'=:\s]([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])", group=1, severity="critical", entropy=4.0),
    _d("AW-SEC-003", "GitHub token", r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b", group=1, severity="critical"),
    _d("AW-SEC-004", "GitLab token", r"\b(glpat-[A-Za-z0-9_\-]{20,})\b", group=1, severity="critical"),
    _d("AW-SEC-005", "Slack token", r"\b(xox[abposr]-[A-Za-z0-9-]{10,72})\b", group=1),
    _d("AW-SEC-006", "Slack webhook", r"(https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})", group=1, severity="medium"),
    _d("AW-SEC-007", "Stripe secret key", r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,99})\b", group=1, severity="critical"),
    _d("AW-SEC-008", "Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})\b", group=1),
    _d("AW-SEC-009", "Google OAuth client secret", r"\b(GOCSPX-[A-Za-z0-9_\-]{28})\b", group=1),
    _d("AW-SEC-010", "LLM provider API key", r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}|sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,})\b", group=1, severity="critical"),
    _d("AW-SEC-011", "Generic sk- API key", r"(?<![A-Za-z0-9_-])(sk-[A-Za-z0-9]{32,64})(?![A-Za-z0-9_-])", group=1, entropy=3.8),
    _d("AW-SEC-012", "Hugging Face token", r"\b(hf_[A-Za-z0-9]{34,40})\b", group=1),
    _d("AW-SEC-013", "Private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----", severity="critical"),
    _d("AW-SEC-014", "JSON Web Token", r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b", group=1, severity="medium"),
    _d("AW-SEC-015", "Password in URL", r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s/:@\"']{1,64}:([^\s/@\"'$<{]{4,128})@[^\s/\"']+", group=1, entropy=2.5),
    _d("AW-SEC-016", "Twilio API key", r"\b(SK[0-9a-fA-F]{32})\b", group=1, severity="medium", entropy=3.5),
    _d("AW-SEC-017", "SendGrid API key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b", group=1),
    _d("AW-SEC-018", "npm access token", r"\b(npm_[A-Za-z0-9]{36})\b", group=1, severity="critical"),
    _d("AW-SEC-019", "PyPI API token", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})\b", group=1, severity="critical"),
    _d("AW-SEC-020", "Discord bot token", r"\b([MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38})\b", group=1, entropy=4.0),
    _d("AW-SEC-021", "Telegram bot token", r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})\b", group=1),
    _d("AW-SEC-022", "Azure storage account key", r"AccountKey=([A-Za-z0-9+/]{86}==)", group=1, severity="critical"),
    _d("AW-SEC-023", "Mailgun API key", r"\b(key-[0-9a-f]{32})\b", group=1, severity="medium", entropy=3.5),
    _d("AW-SEC-024", "Shopify access token", r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b", group=1),
    _d("AW-SEC-025", "Square access token", r"\b(EAAA[A-Za-z0-9_\-]{60})\b", group=1),
    _d("AW-SEC-026", "DigitalOcean token", r"\b(do[opr]_v1_[a-f0-9]{64})\b", group=1, severity="critical"),
    _d("AW-SEC-027", "Supabase service key", r"\b(sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_\-]{20,})\b", group=1, severity="critical"),
    _d("AW-SEC-028", "Database connection string with password", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|mssql)://[^\s:/@\"']+:([^\s@\"'$<{]{4,})@", group=1, severity="critical", entropy=2.5),
    _d("AW-SEC-029", "Generic secret assignment", r"(?i)\b(?:[a-z0-9_.\-]*?(?:secret|passwd|password|pwd|api[_\-]?key|apikey|access[_\-]?token|auth[_\-]?token|client[_\-]?secret|private[_\-]?key))[\"']?\s*(?::=|=>|[=:])\s*[\"']([^\"'\s]{8,200})[\"']", group=1, severity="medium", entropy=3.3),
]  # fmt: skip

_PLACEHOLDER = re.compile(
    r"(?i)(?:x{4,}|\*{3,}|change[_\-]?me|your[_\-]|<[^>]+>|\$\{|\{\{|%\(|example|dummy|placeholder|sample|"
    r"redacted|test|fake|not[_\-]?a[_\-]?real|00000000|12345678|abcdefgh|password1?$|secret$|token$|null|none|undefined|"
    r"process\.env|os\.environ|getenv|env\(|settings\.|config\.)"
)
_DOC_FILES = re.compile(
    r"(?i)(^|/)(?:tests?|spec|__tests__|fixtures?|examples?|docs?|samples?|testdata|mocks?)(/|$)|\.(?:md|rst|txt)$|\.lock$|-lock\.json$"
)


_CLIENT_CONFIG = re.compile(
    r"(?i)(?:google-services\.json|GoogleService-Info\.plist|/res/values/[^/]+\.xml|AndroidManifest\.xml|"
    r"Info\.plist|AppDelegate\.\w+|firebase[^/]*\.(?:js|ts|json)|(?:^|/)\.env(?:\.[\w-]+)?)$"
)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def scan_text(text: str, rel: str, *, commit: str = "") -> Iterator[Finding]:
    doc_like = bool(_DOC_FILES.search(rel))
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            continue
        for d in DETECTORS:
            for m in d.pattern.finditer(line):
                value = m.group(d.group) if d.group else m.group(0)
                if d.min_entropy and entropy(value) < d.min_entropy:
                    continue
                if d.meta.id in ("AW-SEC-029", "AW-SEC-015", "AW-SEC-028", "AW-SEC-011") and _PLACEHOLDER.search(value):
                    continue
                if suppressed(line, d.meta.id) or "pragma: allowlist secret" in line:
                    continue
                severity = d.meta.severity
                note = ""
                if d.meta.id == "AW-SEC-008":
                    # Google/Firebase client keys ship inside apps and web pages by design; the risk is
                    # an unrestricted key, not its presence.
                    severity = "low" if _CLIENT_CONFIG.search(rel) else "medium"
                    note = " Client keys are public by design: restrict it to your app IDs or referrers and the APIs you use."
                confidence = (
                    "high" if d.meta.id not in ("AW-SEC-029", "AW-SEC-011", "AW-SEC-016", "AW-SEC-023") else "medium"
                )
                if doc_like:
                    confidence = "low"
                    severity = {"critical": "medium", "high": "low"}.get(severity, severity)
                where = f" (in git history, commit {commit[:10]})" if commit else ""
                masked = redact(value)
                yield Finding.from_rule(
                    d.meta,
                    f"{d.meta.title.split(': ', 1)[1]} found{where}: {masked}.{note}",
                    file=rel,
                    line=lineno if not commit else 0,
                    column=m.start() + 1,
                    snippet=line.strip()[:240].replace(value, masked) if value else "",
                    confidence=confidence,
                    severity=severity,
                    extra={"commit": commit} if commit else {},
                )


def scan_files(files: list[SourceFile]) -> Iterator[Finding]:
    for f in files:
        if f.path.name in (
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "poetry.lock",
            "Cargo.lock",
            "go.sum",
            "uv.lock",
        ):
            continue
        yield from scan_text(f.text(), f.rel)


GIT_SAFE = [
    "git",
    "-c", "core.fsmonitor=false",
    "-c", "core.pager=cat",
    "-c", "diff.external=",
    "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.allow=never",
    "--no-pager",
]  # fmt: skip


def scan_history(root, *, max_commits: int = 2000, timeout: float = 300.0) -> tuple[list[Finding], str | None]:
    """Scan added lines across history. Returns (findings, error)."""
    cmd = [
        *GIT_SAFE,
        "log", "-p", "--all", "--no-ext-diff", "--no-textconv", "--no-color", "--unified=0",
        f"--max-count={max_commits}", "--format=@@COMMIT@@ %H",
    ]  # fmt: skip
    try:
        proc = subprocess.run(cmd, cwd=root, capture_output=True, timeout=timeout, check=False)
    except FileNotFoundError:
        return [], "git is not installed; history was not scanned"
    except subprocess.TimeoutExpired:
        return [], "git history scan timed out"
    if proc.returncode != 0:
        return [], "not a git repository; history was not scanned"
    findings: dict[str, Finding] = {}
    commit, path, added = "", "", []

    def flush() -> None:
        if commit and path and added:
            for fd in scan_text("\n".join(added), path, commit=commit):
                key = fd.rule_id + fd.snippet
                findings.setdefault(key, fd)  # keep the newest commit that introduced it

    for raw in proc.stdout.decode("utf-8", "replace").splitlines():
        if raw.startswith("@@COMMIT@@ "):
            flush()
            commit, path, added = raw.split(" ", 1)[1].strip(), "", []
        elif raw.startswith("+++ "):
            flush()
            target = raw[4:]
            path = target[2:] if target.startswith("b/") else ""
            added = []
        elif raw.startswith("+") and not raw.startswith("+++"):
            added.append(raw[1:])
    flush()
    return list(findings.values()), None
