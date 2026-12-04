from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET

from auditwright.cli import main
from auditwright.model import Finding, Report, TestCase, TestRun, score
from auditwright.report.formats import to_csv, to_junit, to_markdown, to_sarif, to_text
from auditwright.report.html import render
from auditwright.walk import Project

HOSTILE = '<script>alert(1)</script>"><img src=x onerror=alert(1)>'


def sample_report() -> Report:
    r = Report(tool_version="t", target="/p", started="2026-01-01T00:00:00Z")
    r.findings = [
        Finding(
            "AW-PY-001",
            "Command injection",
            "code",
            "critical",
            f"msg {HOSTILE}",
            file="a.py",
            line=3,
            snippet=HOSTILE,
            cwe="CWE-78",
        ),
        Finding("AW-WEB-005", "Missing HSTS", "pentest", "medium", "no hsts", file="https://x.example/"),
        Finding(
            "AW-SEC-029",
            "Exposed secret",
            "secrets",
            "low",
            '=HYPERLINK("http://evil")',
            file="=cmd|' /C calc'!A0",
            line=1,
        ),
    ]
    r.test_runs = [TestRun("pytest", ["pytest"], 1, 1.0, [TestCase("t1", "m", "failed", 0.1, "boom")])]
    return r


def test_html_escapes_everything_and_has_strict_csp():
    html = render(sample_report())
    assert "<script>alert" not in html and "onerror=alert(1)>" not in html
    assert "&lt;script&gt;" in html
    csp = re.search(r'Content-Security-Policy" content="([^"]+)"', html).group(1)
    assert "default-src 'none'" in csp and "script-src" not in csp and "'sha256-" in csp


def test_sarif_structure():
    doc = json.loads(to_sarif(sample_report()))
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "auditwright"
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]]
    assert "a.py" in uris and not any("://" in u for u in uris)
    rule = next(x for x in run["tool"]["driver"]["rules"] if x["id"] == "AW-PY-001")
    assert rule["properties"]["security-severity"] == "9.5"


def test_csv_neutralises_formulas():
    text = to_csv(sample_report())
    assert "'=HYPERLINK" in text and "'=cmd|" in text


def test_junit_is_valid_xml():
    root = ET.fromstring(to_junit(sample_report(), "medium"))
    failures = root.findall(".//failure")
    assert len(failures) >= 3  # critical + medium findings + failed test


def test_markdown_and_text():
    r = sample_report()
    assert "Command injection" in to_markdown(r)
    text = to_text(r)
    assert "Grade" in text and "\x1b" not in text


def test_score_caps_on_critical():
    r = sample_report()
    assert score(r)["score"] <= 49 and score(r)["grade"] == "F"
    assert score(Report("t", "/p", "now"))["grade"] == "A"


# -- CLI ---------------------------------------------------------------------------------------------


def test_cli_scan_exit_codes_and_files(project, tmp_path, capsys):
    root = project({"app.py": "import os\nfrom flask import request\ndef f():\n    os.system(request.args['c'])\n"})
    out = tmp_path / "out"
    code = main(["scan", str(root), "--offline", "-f", "all", "-o", str(out), "-q"])
    assert code == 1
    assert {p.name for p in out.iterdir()} == {
        "auditwright.html",
        "auditwright.md",
        "auditwright.json",
        "auditwright.sarif",
        "auditwright.junit.xml",
        "auditwright.csv",
    }
    assert main(["scan", str(root), "--offline", "-q", "--fail-on", "critical", "--skip", "code"]) == 0


def test_cli_baseline_and_config(project, capsys):
    root = project({"app.py": "import hashlib\nhashlib.md5(b'x')\n"})
    assert main(["scan", str(root), "--offline", "-q", "--fail-on", "low"]) == 1
    assert main(["baseline", str(root), "--offline", "-q"]) == 0
    assert (
        main(["scan", str(root), "--offline", "-q", "--fail-on", "low", "--baseline", ".auditwright-baseline.json"])
        == 0
    )
    (root / "auditwright.json").write_text(json.dumps({"disable": ["AW-PY-013"]}))
    assert main(["scan", str(root), "--offline", "-q", "--fail-on", "low"]) == 0
    (root / "auditwright.json").write_text("{bad json")
    assert main(["scan", str(root), "--offline", "-q"]) == 2


def test_cli_rules_and_init(project, capsys):
    assert main(["rules", "--format", "json"]) == 0
    rules = json.loads(capsys.readouterr().out)
    assert len(rules) > 150 and len({r["id"] for r in rules}) == len(rules)
    root = project({"x.txt": "x"})
    assert main(["init", str(root)]) == 0 and (root / "auditwright.json").is_file()
    assert main(["init", str(root)]) == 2


def test_pentest_requires_authorisation(capsys):
    assert main(["pentest", "https://example.com"]) == 2
    assert "i-am-authorized" in capsys.readouterr().err


def test_unknown_analyzer_and_format(project):
    root = project({"a.py": "x=1\n"})
    assert main(["scan", str(root), "--only", "nope", "-q"]) == 2
    assert main(["scan", str(root), "-f", "pdf", "-q", "--offline"]) == 2


# -- walking ---------------------------------------------------------------------------------------------


def test_gitignore_and_excludes(project):
    root = project({
        ".gitignore": "build/\n*.log\n!keep.log\n/secret.txt\ndocs/**/draft.md\n",
        "build/a.py": "x", "app.log": "x", "keep.log": "x", "secret.txt": "x", "sub/secret.txt": "x",
        "docs/a/b/draft.md": "x", "node_modules/m/index.js": "x", "src/main.py": "x",
    })  # fmt: skip
    rels = {f.rel for f in Project(root).files()}
    assert rels == {".gitignore", "keep.log", "sub/secret.txt", "src/main.py"}
    assert "src/main.py" not in {f.rel for f in Project(root, exclude=["src/"]).files()}


def test_binary_and_large_files_skipped(project):
    root = project({"a.py": "x = 1\n"})
    (root / "img.png").write_bytes(b"\x89PNG\0\0data")
    (root / "big.py").write_text("x" * 100, encoding="utf-8")
    p = Project(root, max_file_bytes=50)
    assert {f.rel for f in p.files()} == {"a.py"} and p.skipped["binary"] == 1 and p.skipped["too_large"] == 1
