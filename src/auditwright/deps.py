"""Dependency inventory, vulnerability lookup (OSV) and lockfile hygiene.

Lockfile parsers are self-contained: requirements*.txt, poetry.lock, uv.lock,
pdm.lock, Pipfile.lock, package-lock.json / npm-shrinkwrap.json (v1-v3),
yarn.lock (classic and berry), pnpm-lock.yaml, Cargo.lock, go.sum,
Gemfile.lock, composer.lock, packages.lock.json (NuGet) and gradle.lockfile.

Vulnerabilities come from the OSV database (https://osv.dev), queried in
batches; details are cached on disk for three days. Severity is computed from
the advisory's CVSS v3 vector when present, otherwise from the database's own
rating. Advisories in OSV's malicious-package feed (MAL-*) are always critical.
"""

from __future__ import annotations

import json
import os
import re
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import cvss
from .model import Finding, RuleMeta
from .net import Http
from .rules.base import register
from .walk import Project, SourceFile

A06 = "A06:2021 Vulnerable and Outdated Components"
A08 = "A08:2021 Software and Data Integrity Failures"

R_VULN = register(RuleMeta("AW-DEP-001", "Dependency with a known vulnerability", "deps", "high", "CWE-1395", A06,
                           "Upgrade to a fixed version (shown in the finding), or remove the dependency."))  # fmt: skip
R_MAL = register(RuleMeta("AW-DEP-002", "Known malicious package", "deps", "critical", "CWE-506", A08,
                          "Remove the package immediately, rotate every credential the machine could reach, and rebuild from clean images."))  # fmt: skip
R_NOLOCK = register(RuleMeta("AW-DEP-101", "Dependencies without a lockfile", "supply-chain", "low", "CWE-1357", A08,
                             "Commit a lockfile so every install resolves to the same, reviewed versions."))  # fmt: skip
R_HTTP = register(RuleMeta("AW-DEP-102", "Dependency downloaded over plain HTTP", "supply-chain", "high", "CWE-494", A08,
                           "Use HTTPS registry URLs; regenerate the lockfile."))  # fmt: skip
R_GIT = register(RuleMeta("AW-DEP-103", "Dependency from a mutable URL", "supply-chain", "medium", "CWE-829", A08,
                          "Pin git dependencies to a full commit SHA, or publish and depend on a released version."))  # fmt: skip
R_INTEGRITY = register(RuleMeta("AW-DEP-104", "Lockfile entry without an integrity hash", "supply-chain", "medium", "CWE-353", A08,
                                "Regenerate the lockfile with a current package manager so every entry has an integrity hash."))  # fmt: skip
R_UNPINNED = register(RuleMeta("AW-DEP-105", "Unpinned dependency", "supply-chain", "low", "CWE-1357", A08,
                               "Pin with == (or use a lockfile/constraints file) so builds are reproducible."))  # fmt: skip

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"


@dataclass
class Dep:
    ecosystem: str  # OSV ecosystem name
    name: str
    version: str
    file: str
    line: int = 0
    direct: bool | None = None
    vulns: list[dict[str, Any]] = field(default_factory=list)

    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name.lower() if self.ecosystem == "PyPI" else self.name, self.version)


# -- parsers ------------------------------------------------------------------------------

_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9._+!\-]+)")
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*(?:[<>~!]=?|;|$)")


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(f: SourceFile) -> tuple[list[Dep], list[Finding]]:
    deps, findings = [], []
    for i, line in enumerate(f.lines(), 1):
        s = line.split(" #", 1)[0].strip()
        if not s or s.startswith(("#", "-r", "-c", "--", "-e", "-i")):
            continue
        if re.match(r"(?i)^(git\+|hg\+|svn\+|https?://)", s) or "@ git+" in s or "@ http" in s:
            if not re.search(r"@[0-9a-f]{40}\b", s):
                findings.append(
                    Finding.from_rule(
                        R_GIT, f"'{s[:120]}' is not pinned to a commit.", file=f.rel, line=i, snippet=s[:200]
                    )
                )
            if "http://" in s:
                findings.append(
                    Finding.from_rule(R_HTTP, "Downloaded over plain HTTP.", file=f.rel, line=i, snippet=s[:200])
                )
            continue
        m = _REQ.match(s)
        if m:
            deps.append(Dep("PyPI", _norm_py(m.group(1)), m.group(2), f.rel, i))
        elif _REQ_NAME.match(s) and "requirements" in f.path.name:
            findings.append(
                Finding.from_rule(
                    R_UNPINNED,
                    f"'{s[:80]}' has no exact version.",
                    file=f.rel,
                    line=i,
                    snippet=s[:200],
                    confidence="medium",
                )  # fmt: skip
            )
    return deps, findings


def _toml_packages(f: SourceFile, eco: str) -> list[Dep]:
    try:
        data = tomllib.loads(f.text())
    except (tomllib.TOMLDecodeError, ValueError):
        return []
    out = []
    for p in data.get("package", []) or []:
        if isinstance(p, dict) and p.get("name") and p.get("version"):
            src = p.get("source")
            if eco == "crates.io" and isinstance(src, str) and not src.startswith("registry+"):
                continue  # path or git crates are not on crates.io
            name = _norm_py(p["name"]) if eco == "PyPI" else p["name"]
            out.append(Dep(eco, name, str(p["version"]), f.rel))
    return out


def parse_pipfile_lock(f: SourceFile) -> list[Dep]:
    try:
        data = json.loads(f.text())
    except ValueError:
        return []
    out = []
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            v = (info or {}).get("version", "") if isinstance(info, dict) else ""
            if v.startswith("=="):
                out.append(Dep("PyPI", _norm_py(name), v[2:], f.rel, direct=None))
    return out


def parse_package_lock(f: SourceFile) -> tuple[list[Dep], list[Finding]]:
    try:
        data = json.loads(f.text())
    except ValueError:
        return [], []
    deps, findings = [], []
    missing_integrity = 0
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, info in packages.items():
            if not path or not isinstance(info, dict) or info.get("link"):
                continue
            name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
            version = info.get("version")
            resolved = str(info.get("resolved") or "")
            if version:
                deps.append(Dep("npm", name, str(version), f.rel, direct=path.count("node_modules/") == 1))
            if resolved.startswith("http://"):
                findings.append(
                    Finding.from_rule(
                        R_HTTP, f"{name} resolves to {resolved[:120]}.", file=f.rel, snippet=resolved[:200]
                    )
                )
            elif resolved.startswith(("git+", "git:", "github:")) or "codeload.github.com" in resolved:
                findings.append(
                    Finding.from_rule(
                        R_GIT, f"{name} is installed from {resolved[:120]}.", file=f.rel, snippet=resolved[:200]
                    )
                )
            if version and resolved.startswith("https://") and not info.get("integrity"):
                missing_integrity += 1
    else:

        def walk(tree: dict, depth: int) -> None:
            for name, info in (tree or {}).items():
                if isinstance(info, dict) and info.get("version"):
                    deps.append(Dep("npm", name, str(info["version"]), f.rel, direct=depth == 0))
                    walk(info.get("dependencies") or {}, depth + 1)

        walk(data.get("dependencies") or {}, 0)
    if missing_integrity:
        findings.append(
            Finding.from_rule(
                R_INTEGRITY,
                f"{missing_integrity} entries have no integrity hash.",
                file=f.rel,
                snippet=f"{missing_integrity} entries without integrity",
            )  # fmt: skip
        )
    return deps, findings


_YARN_HEAD = re.compile(r'^"?((?:@[^@/"\s]+/)?[^@/"\s]+)@')
_YARN_VER = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?')


def parse_yarn_lock(f: SourceFile) -> tuple[list[Dep], list[Finding]]:
    deps, findings = [], []
    current = None
    for i, line in enumerate(f.lines(), 1):
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            m = _YARN_HEAD.match(line)
            current = m.group(1) if m and not line.startswith("__metadata") else None
            continue
        if current:
            m = _YARN_VER.match(line)
            if m:
                deps.append(Dep("npm", current, m.group(1), f.rel, i))
                current = None
        if line.strip().startswith(("resolved", "resolution")) and "http://" in line:
            findings.append(
                Finding.from_rule(
                    R_HTTP, "A package resolves over plain HTTP.", file=f.rel, line=i, snippet=line.strip()[:200]
                )
            )
    return deps, findings


_PNPM_KEY = re.compile(r"^  '?/?((?:@[^@/\s]+/)?[^@/\s(]+)[@/]([0-9][^\s:(']*)")


def parse_pnpm_lock(f: SourceFile) -> list[Dep]:
    deps, in_packages = [], False
    seen = set()
    for i, line in enumerate(f.lines(), 1):
        if not line.startswith(" "):
            in_packages = line.startswith(("packages:", "snapshots:"))
            continue
        if in_packages:
            m = _PNPM_KEY.match(line)
            if m and (m.group(1), m.group(2)) not in seen:
                seen.add((m.group(1), m.group(2)))
                deps.append(Dep("npm", m.group(1), m.group(2), f.rel, i))
    return deps


def parse_go_sum(f: SourceFile) -> list[Dep]:
    out, seen = [], set()
    for i, line in enumerate(f.lines(), 1):
        parts = line.split()
        if len(parts) < 3:
            continue
        mod, ver = parts[0], parts[1].removesuffix("/go.mod").removesuffix("+incompatible")
        if (mod, ver) not in seen:
            seen.add((mod, ver))
            out.append(Dep("Go", mod, ver, f.rel, i))
    return out


def parse_gemfile_lock(f: SourceFile) -> list[Dep]:
    out, in_specs = [], False
    for i, line in enumerate(f.lines(), 1):
        if line.strip() == "specs:":
            in_specs = True
            continue
        if line and not line.startswith(" "):
            in_specs = False
        if in_specs:
            m = re.match(r"^ {4}([A-Za-z0-9_.\-]+) \(([^)\s]+)\)", line)
            if m:
                out.append(Dep("RubyGems", m.group(1), m.group(2).split("-")[0], f.rel, i))
    return out


def parse_composer_lock(f: SourceFile) -> list[Dep]:
    try:
        data = json.loads(f.text())
    except ValueError:
        return []
    out = []
    for section in ("packages", "packages-dev"):
        for p in data.get(section) or []:
            if isinstance(p, dict) and p.get("name") and p.get("version"):
                out.append(Dep("Packagist", p["name"], str(p["version"]).lstrip("v"), f.rel))
    return out


def parse_nuget_lock(f: SourceFile) -> list[Dep]:
    try:
        data = json.loads(f.text())
    except ValueError:
        return []
    out, seen = [], set()
    for fw in (data.get("dependencies") or {}).values():
        for name, info in (fw or {}).items():
            v = (info or {}).get("resolved") if isinstance(info, dict) else None
            if v and (name, v) not in seen:
                seen.add((name, v))
                out.append(Dep("NuGet", name, v, f.rel, direct=(info or {}).get("type") == "Direct"))
    return out


def parse_gradle_lock(f: SourceFile) -> list[Dep]:
    out = []
    for i, line in enumerate(f.lines(), 1):
        m = re.match(r"^([\w.\-]+):([\w.\-]+):([\w.\-+]+)=", line)
        if m:
            out.append(Dep("Maven", f"{m.group(1)}:{m.group(2)}", m.group(3), f.rel, i))
    return out


LOCKFILES = {
    "poetry.lock": ("PyPI", "toml"), "uv.lock": ("PyPI", "toml"), "pdm.lock": ("PyPI", "toml"),
    "Cargo.lock": ("crates.io", "toml"), "Pipfile.lock": ("PyPI", "pipfile"),
    "package-lock.json": ("npm", "npm"), "npm-shrinkwrap.json": ("npm", "npm"), "yarn.lock": ("npm", "yarn"),
    "pnpm-lock.yaml": ("npm", "pnpm"), "go.sum": ("Go", "gosum"), "Gemfile.lock": ("RubyGems", "gem"),
    "composer.lock": ("Packagist", "composer"), "packages.lock.json": ("NuGet", "nuget"),
    "gradle.lockfile": ("Maven", "gradle"),
}  # fmt: skip
MANIFEST_LOCKS = {
    "package.json": (
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
        "bun.lock",
    ),
    "Cargo.toml": ("Cargo.lock",),
    "Gemfile": ("Gemfile.lock",),
    "composer.json": ("composer.lock",),
    "Pipfile": ("Pipfile.lock",),
    "go.mod": ("go.sum",),
}


def collect(project: Project) -> tuple[list[Dep], list[Finding]]:
    deps: list[Dep] = []
    findings: list[Finding] = []
    for f in project.files():
        name = f.path.name
        if re.match(r"^(.*requirements.*|constraints.*)\.(txt|in)$", name):
            d, fs = parse_requirements(f)
            deps += d
            findings += fs
        elif name in LOCKFILES:
            eco, kind = LOCKFILES[name]
            if kind == "toml":
                deps += _toml_packages(f, eco)
            elif kind == "pipfile":
                deps += parse_pipfile_lock(f)
            elif kind == "npm":
                d, fs = parse_package_lock(f)
                deps += d
                findings += fs
            elif kind == "yarn":
                d, fs = parse_yarn_lock(f)
                deps += d
                findings += fs
            elif kind == "pnpm":
                deps += parse_pnpm_lock(f)
            elif kind == "gosum":
                deps += parse_go_sum(f)
            elif kind == "gem":
                deps += parse_gemfile_lock(f)
            elif kind == "composer":
                deps += parse_composer_lock(f)
            elif kind == "nuget":
                deps += parse_nuget_lock(f)
            elif kind == "gradle":
                deps += parse_gradle_lock(f)
    names_by_dir: dict[str, set[str]] = {}
    for f in project.files():
        names_by_dir.setdefault(str(Path(f.rel).parent), set()).add(f.path.name)
    for f in project.files():
        locks = MANIFEST_LOCKS.get(f.path.name)
        if locks and not names_by_dir.get(str(Path(f.rel).parent), set()) & set(locks):
            if (
                f.path.name == "package.json"
                and '"dependencies"' not in f.text()
                and '"devDependencies"' not in f.text()
            ):
                continue
            findings.append(
                Finding.from_rule(
                    R_NOLOCK, f"{f.rel} has no lockfile ({' or '.join(locks[:2])}).", file=f.rel, snippet=f.path.name
                )  # fmt: skip
            )
    unique: dict[tuple[str, str, str], Dep] = {}
    for d in deps:
        unique.setdefault(d.key(), d)
    return list(unique.values()), findings


# -- OSV ----------------------------------------------------------------------------------------


def _cache_dir() -> Path:
    base = os.environ.get("AUDITWRIGHT_CACHE") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"), "auditwright"
    )
    return Path(base) / "osv"


def _vuln_details(http: Http, vid: str, ttl: float = 3 * 86400) -> dict[str, Any] | None:
    if not re.fullmatch(r"[A-Za-z0-9._:\-]{3,80}", vid):
        return None
    path = _cache_dir() / f"{vid}.json"
    try:
        if path.is_file() and time.time() - path.stat().st_mtime < ttl:
            return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        pass
    resp = http.get(OSV_VULN + vid)
    if resp.status != 200:
        return None
    data = resp.json()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), "utf-8")
    except OSError:
        pass
    return data


def _severity(v: dict[str, Any]) -> tuple[str, float | None]:
    if str(v.get("id", "")).startswith("MAL-"):
        return "critical", None
    best = None
    for s in v.get("severity") or []:
        score = cvss.base_score(str(s.get("score", "")))
        if score is not None:
            best = max(best or 0.0, score)
    if best is not None:
        return cvss.severity_for(best), best
    db = str((v.get("database_specific") or {}).get("severity", "")).upper()
    mapped = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}.get(db)
    return mapped or "medium", None


def _fixed_versions(v: dict[str, Any], dep: Dep) -> list[str]:
    out = []
    for a in v.get("affected") or []:
        pkg = a.get("package") or {}
        if pkg.get("ecosystem") != dep.ecosystem:
            continue
        for r in a.get("ranges") or []:
            for e in r.get("events") or []:
                if "fixed" in e:
                    out.append(str(e["fixed"]))
    return sorted(set(out))[:5]


def query_osv(deps: list[Dep], http: Http | None = None) -> tuple[list[Finding], list[str]]:
    http = http or Http(timeout=30)
    errors: list[str] = []
    ids_for: dict[int, list[str]] = {}
    for start in range(0, len(deps), 500):
        chunk = deps[start : start + 500]
        payload = {
            "queries": [{"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version} for d in chunk]
        }
        try:
            resp = http.post_json(OSV_BATCH, payload)
            results = resp.json().get("results", []) if resp.status == 200 else None
        except (OSError, ValueError) as exc:
            errors.append(f"OSV query failed: {type(exc).__name__}")
            break
        if results is None:
            errors.append(f"OSV query failed: HTTP {resp.status}")
            break
        for i, r in enumerate(results):
            vulns = [v.get("id") for v in (r or {}).get("vulns") or [] if v.get("id")]
            if vulns:
                ids_for[start + i] = vulns
    all_ids = sorted({v for ids in ids_for.values() for v in ids})[:1500]
    details: dict[str, dict[str, Any]] = {}

    def fetch(vid: str):
        try:
            return vid, _vuln_details(http, vid)
        except (OSError, ValueError):
            return vid, None

    with ThreadPoolExecutor(max_workers=8) as pool:
        for vid, data in pool.map(fetch, all_ids):
            if data:
                details[vid] = data
    findings = []
    for idx, ids in ids_for.items():
        dep = deps[idx]
        # Prefer one finding per advisory family: skip IDs that are aliases of another reported ID.
        reported: set[str] = set()
        for vid in ids:
            v = details.get(vid, {"id": vid})
            aliases = set(v.get("aliases") or [])
            if aliases & reported:
                continue
            reported.add(vid)
            reported |= aliases
            sev, score = _severity(v)
            fixed = _fixed_versions(v, dep)
            summary = str(v.get("summary") or v.get("details") or "").strip().splitlines()[0][:200] if v else ""
            cve = next((a for a in sorted(aliases) if a.startswith("CVE-")), "")
            rule = R_MAL if vid.startswith("MAL-") else R_VULN
            msg = f"{dep.name} {dep.version} ({dep.ecosystem}): {vid}{f' / {cve}' if cve else ''}"
            msg += f" - {summary}" if summary else ""
            msg += f". Fixed in {', '.join(fixed)}." if fixed else ". No fixed version published."
            dep.vulns.append(
                {"id": vid, "cve": cve, "severity": sev, "cvss": score, "fixed": fixed, "summary": summary}
            )
            findings.append(
                Finding.from_rule(
                    rule,
                    msg,
                    file=dep.file,
                    line=dep.line,
                    severity=sev,
                    confidence="high",
                    snippet=f"{dep.name}@{dep.version}",
                    extra={
                        "advisory": vid,
                        "cve": cve,
                        "cvss": score,
                        "fixed": fixed,
                        "package": dep.name,
                        "version": dep.version,
                        "ecosystem": dep.ecosystem,
                        "url": f"https://osv.dev/vulnerability/{vid}",
                    },
                )  # fmt: skip
            )
    return findings, errors


def inventory_rows(deps: list[Dep]) -> list[dict[str, Any]]:
    return [
        {k: v for k, v in asdict(d).items() if k != "line"}
        for d in sorted(deps, key=lambda d: (d.ecosystem, d.name.lower(), d.version))
    ]
