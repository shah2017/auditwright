from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from auditwright.engine import Options, scan


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDITWRIGHT_CACHE", str(tmp_path / "cache"))


@pytest.fixture
def project(tmp_path):
    """Write files into a fresh project directory: project({"app.py": "..."})."""
    root = tmp_path / "proj"
    root.mkdir()

    def make(files: dict[str, str]) -> Path:
        for rel, text in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
        return root

    return make


def run_scan(root: Path, *analyzers: str, **kw):
    opts = Options(analyzers=analyzers or ("code", "secrets", "config", "unicode", "crypto"), offline=True, **kw)
    return scan(root, opts)


def rules_of(report) -> set[str]:
    return {f.rule_id for f in report.findings}
