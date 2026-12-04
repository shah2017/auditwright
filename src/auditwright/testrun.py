"""Detect and run a project's test suites, and normalise their results.

Running tests executes the project's code. This module is only invoked by
``auditwright test`` or ``auditwright full --run-tests``, never by a plain
``scan``. Commands are run without a shell, with a time-out, and only a tail of
their output is kept.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET  # noqa: S405 - parses reports written by the test runner we just launched
from pathlib import Path

from .model import TestCase, TestRun
from .walk import Project

TAIL = 6000


def _python_for(root: Path) -> str:
    for cand in (root / ".venv" / "Scripts" / "python.exe", root / ".venv" / "bin" / "python",
                 root / "venv" / "Scripts" / "python.exe", root / "venv" / "bin" / "python"):  # fmt: skip
        if cand.is_file():
            return str(cand)
    return sys.executable


def _has_module(python: str, module: str, cwd: Path) -> bool:
    try:
        r = subprocess.run([python, "-c", f"import {module}"], cwd=cwd, capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def _run(cmd: list[str], cwd: Path, timeout: float) -> tuple[int | None, str, float, str]:
    start = time.monotonic()
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=timeout, check=False)
    except FileNotFoundError:
        return None, "", 0.0, f"{cmd[0]} is not installed"
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"") + (exc.stderr or b"")
        return None, out.decode("utf-8", "replace")[-TAIL:], time.monotonic() - start, f"timed out after {timeout:.0f}s"
    out = (proc.stdout or b"") + b"\n" + (proc.stderr or b"")
    return proc.returncode, out.decode("utf-8", "replace"), time.monotonic() - start, ""


def parse_junit(path: Path) -> list[TestCase]:
    try:
        raw = path.read_bytes()[: 50 * 1024 * 1024]
    except OSError:
        return []
    # Refuse DTDs outright: no entity expansion ("billion laughs") and no external entities.
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        return []
    try:
        root = ET.fromstring(raw)  # noqa: S314  # nosec B314 - DTD-free input, checked above
    except ET.ParseError:
        return []
    cases = []
    for tc in root.iter("testcase"):
        status, msg = "passed", ""
        for child in tc:
            tag = child.tag
            if tag in ("failure", "error"):
                status = "failed" if tag == "failure" else "error"
                msg = (child.get("message") or child.text or "")[:500]
            elif tag == "skipped":
                status = "skipped"
                msg = (child.get("message") or "")[:200]
        try:
            t = float(tc.get("time") or 0)
        except ValueError:
            t = 0.0
        cases.append(TestCase(tc.get("name") or "?", tc.get("classname") or "", status, t, msg))
    return cases


def _pytest(root: Path, timeout: float, coverage: bool) -> TestRun:
    py = _python_for(root)
    with tempfile.TemporaryDirectory(prefix="auditwright-") as tmp:
        junit = Path(tmp) / "junit.xml"
        cov_json = Path(tmp) / "coverage.json"
        use_cov = coverage and _has_module(py, "coverage", root)
        base = [py, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={junit}"]
        cmd = (
            [py, "-m", "coverage", "run", "--branch", f"--data-file={Path(tmp) / '.coverage'}", "-m", *base[2:]]
            if use_cov
            else base
        )
        code, out, dur, err = _run(cmd, root, timeout)
        run = TestRun("pytest", cmd, code, dur, parse_junit(junit), out[-TAIL:], err)
        if use_cov and code is not None:
            _run(
                [py, "-m", "coverage", "json", f"--data-file={Path(tmp) / '.coverage'}", "-o", str(cov_json), "-q"],
                root,
                120,
            )
            try:
                totals = json.loads(cov_json.read_text("utf-8")).get("totals", {})
                run.output_tail = (
                    f"[coverage] {totals.get('percent_covered_display', '?')}% of statements and branches\n"
                    + run.output_tail
                )
                run.coverage = float(totals.get("percent_covered", 0.0))
            except (OSError, ValueError):
                pass
    return run


_UNITTEST_LINE = re.compile(r"^(\w+) \(([\w.]+)\)(?:\.\w+)? \.\.\. (ok|FAIL|ERROR|skipped.*)$")


def _unittest(root: Path, timeout: float) -> TestRun:
    py = _python_for(root)
    cmd = [py, "-m", "unittest", "discover", "-v"]
    code, out, dur, err = _run(cmd, root, timeout)
    cases = []
    for line in out.splitlines():
        m = _UNITTEST_LINE.match(line.strip())
        if m:
            st = {"ok": "passed", "FAIL": "failed", "ERROR": "error"}.get(m.group(3), "skipped")
            cases.append(TestCase(m.group(1), m.group(2), st))
    return TestRun("unittest", cmd, code, dur, cases, out[-TAIL:], err)


def _jest_like(root: Path, timeout: float, runner: str) -> TestRun:
    npx = shutil.which("npx") or shutil.which("npx.cmd") or "npx"
    with tempfile.TemporaryDirectory(prefix="auditwright-") as tmp:
        if runner == "vitest":
            report = Path(tmp) / "junit.xml"
            cmd = [npx, "--no-install", "vitest", "run", "--reporter=junit", f"--outputFile={report}"]
            code, out, dur, err = _run(cmd, root, timeout)
            return TestRun("vitest", cmd, code, dur, parse_junit(report), out[-TAIL:], err)
        report = Path(tmp) / "jest.json"
        cmd = [npx, "--no-install", "jest", "--ci", "--json", f"--outputFile={report}"]
        code, out, dur, err = _run(cmd, root, timeout)
        cases = []
        try:
            data = json.loads(report.read_text("utf-8"))
            for suite in data.get("testResults", []):
                for a in suite.get("assertionResults", []):
                    st = {
                        "passed": "passed",
                        "failed": "failed",
                        "pending": "skipped",
                        "skipped": "skipped",
                        "todo": "skipped",
                    }.get(a.get("status"), "error")
                    msg = "\n".join(a.get("failureMessages") or [])[:500]
                    cases.append(
                        TestCase(
                            a.get("title", "?"),
                            Path(suite.get("name", "")).name,
                            st,
                            (a.get("duration") or 0) / 1000,
                            msg,
                        )
                    )
        except (OSError, ValueError):
            pass
        return TestRun("jest", cmd, code, dur, cases, out[-TAIL:], err)


def _go(root: Path, timeout: float) -> TestRun:
    cmd = ["go", "test", "-json", "./..."]
    code, out, dur, err = _run(cmd, root, timeout)
    cases: dict[tuple[str, str], TestCase] = {}
    for line in out.splitlines():
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not ev.get("Test") or ev.get("Action") not in ("pass", "fail", "skip"):
            continue
        st = {"pass": "passed", "fail": "failed", "skip": "skipped"}[ev["Action"]]
        cases[(ev.get("Package", ""), ev["Test"])] = TestCase(
            ev["Test"], ev.get("Package", ""), st, float(ev.get("Elapsed") or 0)
        )
    return TestRun("go test", cmd, code, dur, list(cases.values()), out[-TAIL:], err)


_CARGO = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)")


def _cargo(root: Path, timeout: float) -> TestRun:
    cmd = ["cargo", "test", "--no-fail-fast", "--color", "never"]
    code, out, dur, err = _run(cmd, root, timeout)
    cases = []
    for line in out.splitlines():
        m = _CARGO.match(line)
        if m:
            cases.append(TestCase(m.group(1), "", {"ok": "passed", "FAILED": "failed"}.get(m.group(2), "skipped")))
    return TestRun("cargo test", cmd, code, dur, cases, out[-TAIL:], err)


def _npm_test(root: Path, timeout: float) -> TestRun:
    npm = shutil.which("npm") or shutil.which("npm.cmd") or "npm"
    cmd = [npm, "test", "--silent"]
    code, out, dur, err = _run(cmd, root, timeout)
    return TestRun("npm test", cmd, code, dur, [], out[-TAIL:], err)


def detect(project: Project) -> list[str]:
    root = project.root
    rels = [f.rel for f in project.files()]
    found = []
    pkg = root / "package.json"
    pkg_text = pkg.read_text("utf-8", "replace") if pkg.is_file() else ""
    py_tests = any(re.search(r"(^|/)(test_[^/]+|[^/]+_test)\.py$", r) for r in rels)
    if py_tests:
        has_pytest = "pytest" in "".join(
            (root / n).read_text("utf-8", "replace")[:100_000] for n in ("pyproject.toml", "requirements-dev.txt", "requirements.txt",
                                                                       "setup.cfg", "tox.ini", "pytest.ini") if (root / n).is_file()
        ) or _has_module(_python_for(root), "pytest", root)  # fmt: skip
        found.append("pytest" if has_pytest else "unittest")
    if '"vitest"' in pkg_text:
        found.append("vitest")
    elif '"jest"' in pkg_text:
        found.append("jest")
    elif re.search(r"\"test\"\s*:\s*\"(?!echo \\\"Error: no test specified)", pkg_text):
        found.append("npm")
    if (root / "go.mod").is_file() and any(r.endswith("_test.go") for r in rels):
        found.append("go")
    if (root / "Cargo.toml").is_file():
        found.append("cargo")
    return found


def run_all(
    project: Project, *, timeout: float = 900.0, coverage: bool = True, only: list[str] | None = None
) -> list[TestRun]:
    runs = []
    for fw in only or detect(project):
        if fw == "pytest":
            runs.append(_pytest(project.root, timeout, coverage))
        elif fw == "unittest":
            runs.append(_unittest(project.root, timeout))
        elif fw in ("jest", "vitest"):
            runs.append(_jest_like(project.root, timeout, fw))
        elif fw == "npm":
            runs.append(_npm_test(project.root, timeout))
        elif fw == "go":
            runs.append(_go(project.root, timeout))
        elif fw == "cargo":
            runs.append(_cargo(project.root, timeout))
    return runs
