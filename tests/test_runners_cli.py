"""Test-runner output parsing for every framework, and the test/gen-tests/full CLI paths."""

from __future__ import annotations

import json

from auditwright import testrun
from auditwright.cli import main
from auditwright.walk import Project

GO_OUT = "\n".join(
    json.dumps(e)
    for e in [
        {"Action": "run", "Package": "ex/a", "Test": "TestOK"},
        {"Action": "pass", "Package": "ex/a", "Test": "TestOK", "Elapsed": 0.01},
        {"Action": "fail", "Package": "ex/a", "Test": "TestBad", "Elapsed": 0.02},
        {"Action": "skip", "Package": "ex/a", "Test": "TestSkip"},
        {"Action": "pass", "Package": "ex/a"},
    ]
)
CARGO_OUT = "running 3 tests\ntest a::ok ... ok\ntest a::bad ... FAILED\ntest a::later ... ignored\n"
UNITTEST_OUT = (
    "test_one (pkg.tests.T) ... ok\ntest_two (pkg.tests.T) ... FAIL\ntest_three (pkg.tests.T) ... skipped 'x'\n"
)


def fake_run(output, code=1):
    def run(cmd, cwd, timeout):
        return code, output, 0.5, ""

    return run


def test_go_parser(monkeypatch, tmp_path):
    monkeypatch.setattr(testrun, "_run", fake_run(GO_OUT))
    run = testrun._go(tmp_path, 10)
    assert run.counts() == {"passed": 1, "failed": 1, "error": 0, "skipped": 1}


def test_cargo_parser(monkeypatch, tmp_path):
    monkeypatch.setattr(testrun, "_run", fake_run(CARGO_OUT))
    assert testrun._cargo(tmp_path, 10).counts() == {"passed": 1, "failed": 1, "error": 0, "skipped": 1}


def test_unittest_parser(monkeypatch, tmp_path):
    monkeypatch.setattr(testrun, "_run", fake_run(UNITTEST_OUT))
    assert testrun._unittest(tmp_path, 10).counts() == {"passed": 1, "failed": 1, "error": 0, "skipped": 1}


def test_jest_and_vitest_reports(monkeypatch, tmp_path):
    def jest_run(cmd, cwd, timeout):
        out = next(a.split("=", 1)[1] for a in cmd if a.startswith("--outputFile="))
        if "jest" in cmd:
            data = {"testResults": [{"name": "/x/a.test.js", "assertionResults": [
                {"title": "adds", "status": "passed", "duration": 3},
                {"title": "breaks", "status": "failed", "failureMessages": ["expected 1"]},
                {"title": "later", "status": "todo"},
            ]}]}  # fmt: skip
            open(out, "w", encoding="utf-8").write(json.dumps(data))
        else:
            open(out, "w", encoding="utf-8").write(
                '<testsuites><testsuite><testcase name="ok" classname="a"/>'
                '<testcase name="bad" classname="a"><failure message="boom"/></testcase></testsuite></testsuites>'
            )
        return 1, "", 1.0, ""

    monkeypatch.setattr(testrun, "_run", jest_run)
    assert testrun._jest_like(tmp_path, 10, "jest").counts() == {"passed": 1, "failed": 1, "error": 0, "skipped": 1}
    assert testrun._jest_like(tmp_path, 10, "vitest").counts() == {"passed": 1, "failed": 1, "error": 0, "skipped": 0}


def test_junit_with_dtd_is_refused(tmp_path):
    bomb = tmp_path / "j.xml"
    bomb.write_text('<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa">]><testsuite><testcase name="x"/></testsuite>')
    assert testrun.parse_junit(bomb) == []
    good = tmp_path / "g.xml"
    good.write_text('<testsuite><testcase name="x" time="0.5"><skipped message="later"/></testcase></testsuite>')
    (case,) = testrun.parse_junit(good)
    assert case.status == "skipped" and case.time == 0.5


def test_missing_tool_is_reported(tmp_path):
    code, _, _, err = testrun._run(["definitely-not-a-test-runner-aw"], tmp_path, 10)
    assert code is None and "not installed" in err


def test_detect_frameworks(project):
    root = project({
        "package.json": '{"devDependencies": {"vitest": "^1"}}',
        "go.mod": "module ex\n", "x_test.go": "package ex\n", "Cargo.toml": "[package]\n",
    })  # fmt: skip
    assert testrun.detect(Project(root)) == ["vitest", "go", "cargo"]
    root2 = project({"package.json": '{"scripts": {"test": "mocha"}}', "go.mod": "module ex\n"})
    for leftover in ("go.mod", "Cargo.toml", "x_test.go"):
        (root2 / leftover).unlink(missing_ok=True)
    assert testrun.detect(Project(root2)) == ["npm"]


PROJECT = {
    "calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n\ndef untested(text: str) -> str:\n    return text.strip()\n",
    "test_calc.py": "from calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    "requirements-dev.txt": "pytest\n",
}


def test_cli_test_command(project, tmp_path, capsys):
    root = project(PROJECT)
    assert main(["test", str(root), "--no-coverage", "-q", "-f", "json", "-o", str(tmp_path / "o")]) == 0
    data = json.loads((tmp_path / "o" / "auditwright.json").read_text(encoding="utf-8"))
    assert data["test_runs"][0]["framework"] == "pytest"


def test_cli_full_with_tests(project, tmp_path):
    root = project(PROJECT)
    code = main(["full", str(root), "--offline", "--run-tests", "-q", "-o", str(tmp_path / "o"), "--name", "Demo"])
    assert code == 0
    data = json.loads((tmp_path / "o" / "auditwright.json").read_text(encoding="utf-8"))
    assert data["target"] == "Demo" and data["test_runs"] and any("coverage gaps" in n for n in data["notes"])
    html = (tmp_path / "o" / "auditwright.html").read_text(encoding="utf-8")
    assert "Demo" in html and str(root) not in html


def test_cli_gen_tests(project, capsys):
    root = project(PROJECT)
    assert main(["gen-tests", str(root)]) == 0
    assert "would test calc.untested" in capsys.readouterr().out
    dest = root / "tests" / "generated" / "test_aw_calc.py"
    dest.parent.mkdir(parents=True)
    dest.write_text("# keep me", encoding="utf-8")
    assert main(["gen-tests", str(root), "--write"]) == 0
    assert "not overwritten" in capsys.readouterr().out and dest.read_text(encoding="utf-8") == "# keep me"
    assert main(["gen-tests", str(root), "--write", "--force"]) == 0
    assert "_call(untested" in dest.read_text(encoding="utf-8")


def test_full_pentest_requires_authorisation(project):
    assert main(["full", str(project({"a.py": "x = 1\n"})), "--offline", "-q", "--pentest", "https://example.com"]) == 2


def test_test_command_without_suites(project, capsys):
    assert main(["test", str(project({"README.md": "hi\n"}))]) == 0
    assert "no test suites" in capsys.readouterr().err
